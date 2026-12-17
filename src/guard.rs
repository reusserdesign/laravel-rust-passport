//! Checking access tokens on API requests: the request guard for `Authenticate::via`, the
//! [`token`] the request carries, and middleware that requires scopes.

use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;

use laravel::auth::RequestGuard;
use laravel::http::{Middleware, Next, Request, Response, StatusCode};
use laravel::str::Uuid;
use laravel::time::Timestamp;
use serde::Serialize;
use serde_json::Value;

use crate::OAuthUser;
use crate::config::config;
use crate::keys::Keys;
use crate::models::{AccessToken, Client};
use crate::tokens::{now, resource_of};

/// A live access token, as a request presented it.
#[derive(Clone, Debug, Serialize)]
pub struct Token {
    /// The access token's record ID, empty for the API cookie.
    pub id: String,
    /// The client the token was issued to, `None` for the API cookie.
    pub client_id: Option<Uuid>,
    /// The user the token acts for, or `None` for a client acting for itself.
    pub user_id: Option<i64>,
    pub scopes: Vec<String>,
    /// The resource the token is bound to, such as an MCP server's URL.
    pub resource: Option<String>,
    pub expires_at: Timestamp,
    /// Whether this is the API cookie of the application's own JavaScript, which has every scope
    /// and no record.
    pub transient: bool,
}

impl Token {
    /// Whether the token grants `scope`, directly, through a scope that includes it, or through
    /// [`ALL_SCOPES`](crate::ALL_SCOPES).
    #[must_use]
    pub fn can(&self, scope: &str) -> bool {
        self.scopes.iter().any(|granted| granted == crate::ALL_SCOPES)
            || config().expand(&self.scopes).iter().any(|granted| granted == scope)
    }

    #[must_use]
    pub fn cant(&self, scope: &str) -> bool {
        !self.can(scope)
    }
}

/// The access token in the request's `Authorization: Bearer` header, if it's signed by this
/// server, current, and not revoked, its client is still active, and the user it acts for, if
/// any, can still be found and may still connect the client. Without one, the API cookie
/// [`CreateFreshApiToken`](crate::CreateFreshApiToken) sets, when the request also carries the
/// session's CSRF token.
///
/// # Errors
///
/// Fails when the signing key, the database, or finding the user does.
pub async fn token(request: &Request) -> laravel::Result<Option<Token>> {
    let Some((token, client)) = live_token(request).await? else {
        return Ok(None);
    };
    if let Some(user_id) = token.user_id {
        let allows = laravel::resolve::<UserCheck>().await?;
        if !(allows.0)(user_id, client).await? {
            return Ok(None);
        }
    }
    Ok(Some(token))
}

type UserCheckFuture = Pin<Box<dyn Future<Output = laravel::Result<bool>> + Send>>;

/// Whether the user a token acts for can still be found and may still connect its client, for
/// checks such as [`token`] that don't know the application's user type.
#[derive(Clone)]
pub(crate) struct UserCheck(Arc<dyn Fn(i64, Option<Client>) -> UserCheckFuture + Send + Sync>);

impl UserCheck {
    pub(crate) fn new<U: OAuthUser>() -> Self {
        Self(Arc::new(|user_id, client| {
            Box::pin(async move { Ok(allowed_user::<U>(user_id, client.as_ref()).await?.is_some()) })
        }))
    }
}

impl fmt::Debug for UserCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserCheck")
    }
}

/// The user `user_id`, if they can still be found and, with a client, may still connect it.
async fn allowed_user<U: OAuthUser>(user_id: i64, client: Option<&Client>) -> laravel::Result<Option<U>> {
    Ok(U::find_oauth_user(user_id)
        .await?
        .filter(|user| client.is_none_or(|client| user.may_connect(client))))
}

async fn live_token(request: &Request) -> laravel::Result<Option<(Token, Option<Client>)>> {
    let Some(bearer) = request.bearer_token() else {
        return Ok(crate::cookie::cookie_token(request)?.map(|token| (token, None)));
    };
    let keys = laravel::resolve::<Keys>().await?;
    let Some(claims) = keys.verify(bearer, now().as_second()) else {
        return Ok(None);
    };
    let Some(jti) = claims.get("jti").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(record) = AccessToken::find(jti.to_owned()).await? else {
        return Ok(None);
    };
    let audience = claims.get("aud").and_then(Value::as_str);
    let expected = record.resource.clone().unwrap_or_else(|| record.client_id.to_string());
    if record.revoked || record.expires_at <= now() || audience != Some(expected.as_str()) {
        return Ok(None);
    }
    // A token bound to a resource, such as one MCP server, works only there.
    if record
        .resource
        .as_ref()
        .is_some_and(|resource| *resource != resource_of(request))
    {
        return Ok(None);
    }
    let Some(client) = Client::find_active(&record.client_id.to_string()).await? else {
        return Ok(None);
    };
    let token = Token {
        id: record.id,
        client_id: Some(record.client_id),
        user_id: record.user_id,
        scopes: record.scopes.0,
        resource: record.resource,
        expires_at: record.expires_at,
        transient: false,
    };
    Ok(Some((token, Some(client))))
}

/// The request guard for routes that take access tokens, for the application's user model `U`.
/// A client credentials token acts for no user, so it doesn't pass; check those with [`Scopes`].
///
/// ```ignore
/// use laravel::auth::Authenticate;
///
/// route.middleware(Authenticate::via::<passport::TokenGuard<User>>()).group(|route| {
///     route.get("/api/me", users::me);
/// });
/// ```
pub struct TokenGuard<U>(PhantomData<fn() -> U>);

impl<U> TokenGuard<U> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> fmt::Debug for TokenGuard<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenGuard")
    }
}

impl<U: OAuthUser> RequestGuard for TokenGuard<U> {
    type User = U;

    async fn user(&self, request: &mut Request) -> laravel::Result<Option<U>> {
        let Some((token, client)) = live_token(request).await? else {
            return Ok(None);
        };
        let Some(user_id) = token.user_id else {
            return Ok(None);
        };
        allowed_user::<U>(user_id, client.as_ref()).await
    }
}

/// Middleware that requires an access token with scopes: all of them with [`Scopes::all`], or at
/// least one with [`Scopes::any`]. A request without a live token gets a `401`, and a token
/// without the scopes gets a `403` that names them.
///
/// ```ignore
/// route.post("/mcp", handler).middleware((
///     Authenticate::via::<passport::TokenGuard<User>>(),
///     passport::Scopes::any(["mcp:use", "mcp:read"]),
/// ));
/// ```
#[derive(Clone, Debug)]
pub struct Scopes {
    scopes: Vec<String>,
    all: bool,
    /// Whether only a token a client holds for itself passes, not one acting for a user.
    client_only: bool,
}

impl Scopes {
    pub fn all(scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
            all: true,
            client_only: false,
        }
    }

    pub fn any(scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
            all: false,
            client_only: false,
        }
    }

    /// Require a client credentials token, one a client holds for itself rather than for a user,
    /// with every one of `scopes`. It's for routes that only other services call, as Laravel
    /// Passport's `EnsureClientIsResourceOwner` middleware is. A token acting for a user gets a
    /// `401`.
    ///
    /// ```ignore
    /// route.post("/webhooks/orders", orders::sync).middleware(passport::Scopes::client(["orders"]));
    /// ```
    pub fn client(scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            client_only: true,
            ..Self::all(scopes)
        }
    }
}

impl Middleware for Scopes {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let Some(token) = token(&request)
            .await?
            .filter(|token| !self.client_only || token.user_id.is_none())
        else {
            return Ok(bearer_error(StatusCode::UNAUTHORIZED, "invalid_token", None));
        };
        let allowed = if self.all {
            self.scopes.iter().all(|scope| token.can(scope))
        } else {
            self.scopes.is_empty() || self.scopes.iter().any(|scope| token.can(scope))
        };
        if !allowed {
            return Ok(bearer_error(
                StatusCode::FORBIDDEN,
                "insufficient_scope",
                Some(&self.scopes.join(" ")),
            ));
        }
        Ok(next.run(request).await)
    }
}

fn bearer_error(status: StatusCode, error: &str, scope: Option<&str>) -> Response {
    let mut challenge = format!("Bearer error=\"{error}\"");
    if let Some(scope) = scope {
        challenge.push_str(&format!(", scope=\"{scope}\""));
    }
    Response::new(laravel::http::Json(serde_json::json!({ "error": error })))
        .with_status(status)
        .with_header("www-authenticate", challenge)
}
