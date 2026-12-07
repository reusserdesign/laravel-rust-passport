//! Hooks for packages that build on Passport, as OpenID Connect adds ID tokens to its token
//! responses. An extension may carry fields from the authorization request in the authorization
//! code, and add fields to the token endpoint's answer.
//!
//! Register one in the package's provider, or the application's `with_config`:
//!
//! ```ignore
//! .with_config(|config, _| {
//!     config.section_mut::<passport::PassportConfig>().extensions.push(MyExtension);
//! })
//! ```

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use laravel::http::Request;
use serde_json::{Map, Value};

use crate::keys::Keys;
use crate::models::Client;

/// A boxed future, which trait objects return for their async methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Fields an extension adds, such as `nonce` to an authorization code or `id_token` to a token
/// response.
pub type Fields = Map<String, Value>;

/// Adds to what Passport issues. Every method has a default that adds nothing.
pub trait Extension: Send + Sync + 'static {
    /// Fields to carry in the authorization code for `authorization`, read when the signed-in
    /// user opens the consent screen, or is sent straight back to the client. The code is
    /// encrypted, so the client can't read or change them, and they come back to
    /// [`token_response`](Self::token_response) as [`IssuedToken::authorization`].
    fn authorization<'a>(&'a self, authorization: &'a Authorization<'a>) -> BoxFuture<'a, laravel::Result<Fields>> {
        let _ = authorization;
        Box::pin(async { Ok(Fields::new()) })
    }

    /// Fields to add to the token endpoint's answer for `issued`. Fields Passport sets itself,
    /// such as `access_token`, can't be replaced.
    fn token_response<'a>(&'a self, issued: &'a IssuedToken<'a>) -> BoxFuture<'a, laravel::Result<Fields>> {
        let _ = issued;
        Box::pin(async { Ok(Fields::new()) })
    }
}

/// An authorization request a signed-in user is answering.
#[derive(Debug)]
pub struct Authorization<'a> {
    /// The browser's request to `GET /oauth/authorize`, with the user's session.
    pub request: &'a Request,
    /// The client asking.
    pub client: &'a Client,
    /// The signed-in user.
    pub user_id: i64,
    /// The scopes the client asked for.
    pub scopes: &'a [String],
    pub(crate) params: &'a HashMap<String, String>,
}

impl Authorization<'_> {
    /// A parameter of the authorization request, such as `nonce`.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .get(name)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    }
}

/// An access token the token endpoint is about to answer with.
#[derive(Debug)]
pub struct IssuedToken<'a> {
    /// The grant, such as `authorization_code`, `refresh_token`, or the device code grant's URN.
    pub grant_type: &'a str,
    /// The client the token is issued to.
    pub client: &'a Client,
    /// The user the token acts for, or `None` for the client itself.
    pub user_id: Option<i64>,
    /// The scopes the token grants.
    pub scopes: &'a [String],
    /// The access token, as the client gets it.
    pub access_token: &'a str,
    /// Seconds until the access token expires.
    pub expires_in: i64,
    /// The fields [`Extension::authorization`] carried in the authorization code, for the
    /// authorization code grant. Empty for other grants.
    pub authorization: &'a Fields,
    /// The keys that signed the access token.
    pub keys: &'a Keys,
}

/// The extensions registered in [`PassportConfig::extensions`](crate::PassportConfig::extensions),
/// called in the order they were added.
#[derive(Clone, Default)]
pub struct Extensions(Vec<Arc<dyn Extension>>);

impl Extensions {
    /// Add an extension.
    pub fn push(&mut self, extension: impl Extension) {
        self.0.push(Arc::new(extension));
    }

    /// Whether no extension is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Arc<dyn Extension>> {
        self.0.iter()
    }
}

impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Extensions({})", self.0.len())
    }
}

/// The fields every extension carries in the code for `authorization`.
pub(crate) async fn authorization_fields(authorization: &Authorization<'_>) -> laravel::Result<Fields> {
    let mut fields = Fields::new();
    for extension in crate::config::config().extensions.iter() {
        fields.extend(extension.authorization(authorization).await?);
    }
    Ok(fields)
}

/// The fields every extension adds to the answer for `issued`.
pub(crate) async fn token_response_fields(issued: &IssuedToken<'_>) -> laravel::Result<Fields> {
    let mut fields = Fields::new();
    for extension in crate::config::config().extensions.iter() {
        fields.extend(extension.token_response(issued).await?);
    }
    Ok(fields)
}
