//! The password grant: a first-party client trades a user's username and password for tokens.
//! It works only while [`PassportConfig::password_grant`](crate::PassportConfig::password_grant)
//! is on, for clients with the `password` grant type.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::http::Request;
use laravel::rate_limit::{self, Limit};

use super::token::{Granted, OAuthError, TokenRequest, bound_resource, requested_scopes, unauthorized_client};
use crate::OAuthUser;
use crate::clients::PASSWORD;
use crate::keys::Keys;
use crate::models::Client;
use crate::tokens::{Grant, issue};

/// How many wrong passwords one username may get from one address.
const FAILED_LOGIN_LIMIT: Limit = Limit::per_minute(5);

type CheckFuture = Pin<Box<dyn Future<Output = laravel::Result<Option<i64>>> + Send>>;

/// Finds the user a username and password belong to, if they may connect the client, for the
/// token endpoint, which doesn't know the application's user type.
#[derive(Clone)]
pub(crate) struct PasswordCheck(Arc<dyn Fn(String, String, Client) -> CheckFuture + Send + Sync>);

impl PasswordCheck {
    pub(crate) fn new<U: OAuthUser>() -> Self {
        Self(Arc::new(|username, password, client| {
            Box::pin(async move {
                let Some(user) = U::find_for_passport(&username).await? else {
                    // As long as checking a password, so a missing user can't be told apart.
                    let _ = laravel::hash::make(&password).await;
                    return Ok(None);
                };
                if !user.validate_for_passport_password_grant(&password).await || !user.may_connect(&client) {
                    return Ok(None);
                }
                Ok(Some(user.auth_id()))
            })
        }))
    }
}

impl fmt::Debug for PasswordCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasswordCheck")
    }
}

pub(crate) async fn exchange(request: &Request, client: &Client, input: &TokenRequest, keys: &Keys) -> Granted {
    if !client.has_grant_type(PASSWORD) {
        return Ok(Err(unauthorized_client()));
    }
    let username = input.username.as_deref().map(str::trim).unwrap_or_default();
    let password = input
        .password
        .as_ref()
        .map(|password| password.as_str())
        .unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        return Ok(Err(OAuthError::new(
            "invalid_request",
            "The request needs a username and a password.",
        )));
    }
    let scopes = match requested_scopes(input.scope.as_deref()) {
        Ok(scopes) => scopes,
        Err(error) => return Ok(Err(error)),
    };
    let resource = match bound_resource(None, input) {
        Ok(resource) => resource,
        Err(error) => return Ok(Err(error)),
    };

    let key = format!("passport.password:{}|{}", username.to_lowercase(), request.ip());
    if rate_limit::check(&key, FAILED_LOGIN_LIMIT).await?.is_err() {
        return Ok(Err(OAuthError::too_many("invalid_grant")));
    }
    let check = laravel::resolve::<PasswordCheck>().await?;
    let Some(user_id) = (check.0)(username.to_owned(), password.to_owned(), client.clone()).await? else {
        rate_limit::hit(&key, FAILED_LOGIN_LIMIT).await?;
        return Ok(Err(OAuthError::invalid_grant("The user credentials were incorrect.")));
    };
    rate_limit::clear(&key).await?;

    let grant = Grant {
        resource,
        refresh: client.has_grant_type("refresh_token"),
        ..Grant::new(client, Some(user_id), scopes)
    };
    Ok(Ok(issue(keys, grant).await?))
}
