//! `GET /oauth/authorize`: a client asks a signed-in user for access, the user approves or
//! denies it on the consent screen, and the client gets an authorization code.
//!
//! Each consent screen holds its own pending request in the session, keyed by its `authToken`,
//! so a retry or a second tab doesn't make an open screen stale. A screen that is stale anyway,
//! such as after its session ended, gets the `oauth/authorize-expired` page with a `409`.

use std::collections::HashMap;
use std::marker::PhantomData;

use laravel::auth::{Auth, Authenticated};
use laravel::axum::extract::FromRequestParts as _;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::inertia::{self, props};
use laravel::model::create;
use serde::{Deserialize, Serialize};

use serde_json::json;
use subtle::ConstantTimeEq as _;

use super::{away, with_fragment, with_query};
use crate::OAuthUser;
use crate::clients::IMPLICIT;
use crate::config::config;
use crate::keys::Keys;
use crate::models::{AccessToken, AuthCode, Client, JsonText};
use crate::payloads::{AuthCodePayload, seal};
use crate::tokens::{Grant, after, identifier, issue, now, valid_resource};

/// The session key of the pending authorization requests.
const PENDING: &str = "passport.authorizations";

/// How many consent screens a session keeps open at once, few enough for a cookie session.
const MAX_PENDING: usize = 5;

/// How long a consent screen stays valid, in seconds.
const PENDING_LIFETIME: i64 = 3600;

/// An authorization request the user is looking at.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Pending {
    pub token: String,
    pub user_id: i64,
    pub client_id: String,
    pub redirect_uri: String,
    /// Whether the request named its redirect URI, which the token request must then repeat.
    pub explicit_redirect: bool,
    pub scopes: Vec<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    /// The device code a device flow's consent screen approves.
    #[serde(default)]
    pub device_code_id: Option<String>,
    pub created_at: i64,
    /// Whether this is the implicit grant, whose answers go in the redirect's fragment.
    #[serde(default)]
    pub implicit: bool,
    /// Whether errors found before the user answers show a page rather than going to the
    /// redirect URI, which anyone could have registered when any redirect domain is allowed.
    #[serde(skip)]
    pub error_page: bool,
    /// What [extensions](crate::extension::Extension) carry in the code.
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub extra: crate::extension::Fields,
}

impl Pending {
    /// An error found before the user answers, for the client unless it gets a page.
    fn rejection(&self, error: &'static str, description: &'static str) -> Rejection {
        if self.error_page {
            return Rejection::Page(description);
        }
        Rejection::Client {
            redirect_uri: self.redirect_uri.clone(),
            state: self.state.clone(),
            error,
            description,
            fragment: self.implicit,
        }
    }

    /// `url` with `params` where this grant puts its answers.
    fn answer(&self, params: &[(&str, Option<&str>)]) -> String {
        if self.implicit {
            with_fragment(&self.redirect_uri, params)
        } else {
            with_query(&self.redirect_uri, params)
        }
    }
}

/// Why an authorization request can't go on.
enum Rejection {
    /// The client or its redirect URI isn't known, so the error can't go back to it.
    Page(&'static str),
    /// An error for the client, sent back to its redirect URI.
    Client {
        redirect_uri: String,
        state: Option<String>,
        error: &'static str,
        description: &'static str,
        /// Whether the error goes in the fragment, for the implicit grant.
        fragment: bool,
    },
}

/// The session key set while a `prompt=login` request waits for the user to sign in again.
const PROMPTED_FOR_LOGIN: &str = "passport.prompted_for_login";

/// Handles the `prompt` parameter before [`Authenticate`](laravel::auth::Authenticate) does, for
/// the application's user model `U`. A guest's `prompt=none` request gets `login_required`
/// rather than the login page. A signed-in user's `prompt=login` request signs them out, so
/// [`Authenticate`](laravel::auth::Authenticate) sends them to the login page and back, as
/// Laravel Passport does.
pub(crate) struct Prompt<U>(PhantomData<fn() -> U>);

impl<U> Prompt<U> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Clone for Prompt<U> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<U> std::fmt::Debug for Prompt<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Prompt")
    }
}

impl<U: OAuthUser> Middleware for Prompt<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let query = query(&request);
        let prompt: Vec<&str> = query
            .get("prompt")
            .map(|prompt| prompt.split_whitespace().collect())
            .unwrap_or_default();
        let authenticated = request.authenticated().await?;
        // `none` overrides every other value.
        if prompt.contains(&"login") && !prompt.contains(&"none") && authenticated {
            if request.session()?.get::<bool>(PROMPTED_FOR_LOGIN) == Some(true) {
                return Ok(next.run(request).await);
            }
            // `Auth` comes from the request's parts, which a middleware reaches by taking the
            // request apart.
            let (mut parts, body) = request.into_http().into_parts();
            Auth::<U>::from_request_parts(&mut parts, &()).await?.logout().await?;
            let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, body));
            request.session()?.put(PROMPTED_FOR_LOGIN, true);
            return Ok(next.run(request).await);
        }
        if !prompt.contains(&"none") || authenticated {
            return Ok(next.run(request).await);
        }
        match validate(&query).await {
            Ok(pending) => reject(
                &request,
                pending.rejection("login_required", "The user isn't signed in."),
            ),
            Err(rejection) => reject(&request, rejection),
        }
    }
}

/// `GET /oauth/authorize`
pub async fn show<U: OAuthUser>(user: Authenticated<U>, request: Request) -> laravel::Result<Response> {
    let query = query(&request);
    let pending = match validate(&query).await {
        Ok(pending) => pending,
        Err(rejection) => return reject(&request, rejection),
    };
    let prompt: Vec<&str> = query
        .get("prompt")
        .map(|p| p.split_whitespace().collect())
        .unwrap_or_default();
    request.session()?.forget(PROMPTED_FOR_LOGIN);

    let client = Client::find_active(&pending.client_id)
        .await?
        .ok_or_else(|| laravel::abort_with(400, "The client is no longer active."))?;
    if !user.may_connect(&client) {
        return Err(laravel::abort_with(403, "You can't connect this application."));
    }

    let extra = crate::extension::authorization_fields(&crate::extension::Authorization {
        request: &request,
        client: &client,
        user_id: user.auth_id(),
        scopes: &pending.scopes,
        params: &query,
    })
    .await?;
    let pending = Pending {
        user_id: user.auth_id(),
        extra,
        ..pending
    };
    if !prompt.contains(&"consent")
        && (client.skips_authorization()
            || (!client.registered && client.identifiable() && granted_before(&pending, &client).await?))
    {
        return approve_pending(&request, &pending, pending.scopes.clone()).await;
    }
    if prompt.contains(&"none") {
        return reject(
            &request,
            pending.rejection("consent_required", "The user hasn't approved this client."),
        );
    }

    remember(&request, pending.clone())?;
    consent_screen(
        &request,
        &client,
        &pending,
        props! {
            "approveUrl" => laravel::url::to("/oauth/authorize"),
            "denyUrl" => laravel::url::to("/oauth/authorize/deny"),
        },
    )
}

/// The `oauth/authorize` page for a pending request, with `extra` added to the props every
/// consent screen has.
pub(crate) fn consent_screen(
    request: &Request,
    client: &Client,
    pending: &Pending,
    extra: inertia::Props,
) -> laravel::Result<Response> {
    let settings = config();
    let describe = |ids: &[String]| {
        ids.iter()
            .map(|id| json!({ "id": id, "description": settings.scope(id).map_or(id.as_str(), |s| &s.description) }))
            .collect::<Vec<_>>()
    };
    let redirect_host = url::Url::parse(&pending.redirect_uri)
        .ok()
        .map(|url| url.host_str().map_or_else(|| url.scheme().to_owned(), str::to_owned));

    let mut props = props! {
        "client" => json!({
            "id": client.id.to_string(),
            "name": client.name,
            "logoUri": client.logo_uri,
            "clientUri": client.client_uri,
            "registered": client.registered,
            "redirectHost": redirect_host,
        }),
        "scopes" => describe(&pending.scopes),
        "includedScopes" => describe(&settings.expand(&pending.scopes)),
        "authToken" => pending.token.clone(),
        "csrfToken" => request.session()?.token(),
    };
    for (key, value) in extra {
        props.insert(key, value);
    }
    Ok(Response::new(inertia::render("oauth/authorize", props)))
}

#[laravel::input]
pub struct Decision {
    pub(crate) auth_token: Option<String>,
    /// Narrower scopes than the client asked for, separated by spaces, such as `mcp:read` when
    /// the user approves read-only access.
    pub(crate) scope: Option<String>,
}

/// The scopes the user approved: those the client asked for, or narrower ones the consent
/// screen posted as `scope`. `None` when the user chose a scope the client didn't ask for.
pub(crate) fn chosen_scopes(asked: &[String], chosen: Option<&str>) -> Option<Vec<String>> {
    let chosen: Vec<String> = chosen
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if chosen.is_empty() {
        return Some(asked.to_vec());
    }
    let allowed = config().expand(asked);
    chosen.iter().all(|scope| allowed.contains(scope)).then_some(chosen)
}

/// `POST /oauth/authorize`: the user approves. A native form post, not an Inertia visit, since
/// the answer is a redirect to the client's site.
pub async fn approve<U: OAuthUser>(user: Authenticated<U>, request: Request) -> laravel::Result<Response> {
    let decision: Decision = request.parse()?;
    let Some(pending) = take(
        &request,
        decision.auth_token.as_deref().unwrap_or_default(),
        user.auth_id(),
        false,
    )?
    else {
        return expired();
    };
    let Some(client) = Client::find_active(&pending.client_id).await? else {
        return expired();
    };
    if !user.may_connect(&client) {
        return Err(laravel::abort_with(403, "You can't connect this application."));
    }

    let Some(scopes) = chosen_scopes(&pending.scopes, decision.scope.as_deref()) else {
        return Err(laravel::abort_with(
            400,
            "Only scopes the client asked for can be approved.",
        ));
    };
    approve_pending(&request, &pending, scopes).await
}

/// `POST /oauth/authorize/deny`: the user denies, and the client hears so.
pub async fn deny<U: OAuthUser>(user: Authenticated<U>, request: Request) -> laravel::Result<Response> {
    let decision: Decision = request.parse()?;
    let Some(pending) = take(
        &request,
        decision.auth_token.as_deref().unwrap_or_default(),
        user.auth_id(),
        false,
    )?
    else {
        return expired();
    };
    let url = pending.answer(&[
        ("error", Some("access_denied")),
        ("error_description", Some("The user denied the request.")),
        ("state", pending.state.as_deref()),
    ]);
    away(&request, &url)
}

pub(crate) fn expired() -> laravel::Result<Response> {
    Ok(Response::new(inertia::render("oauth/authorize-expired", props! {})).with_status(409))
}

async fn approve_pending(request: &Request, pending: &Pending, scopes: Vec<String>) -> laravel::Result<Response> {
    if pending.implicit {
        return approve_implicit(request, pending, scopes).await;
    }
    let client_id = pending
        .client_id
        .parse::<laravel::str::Uuid>()
        .map_err(|_| laravel::abort_with(400, "The client is no longer active."))?;
    let id = identifier();
    let expires_at = after(config().auth_code_lifetime);
    create!(AuthCode {
        id: id.clone(),
        user_id: pending.user_id,
        client_id: client_id,
        scopes: JsonText(scopes.clone()),
        revoked: false,
        expires_at: expires_at,
    })
    .await?;
    let code = seal(&AuthCodePayload {
        client_id: client_id.to_string(),
        redirect_uri: pending.explicit_redirect.then(|| pending.redirect_uri.clone()),
        auth_code_id: id,
        scopes,
        user_id: Some(pending.user_id.to_string()),
        expire_time: expires_at.as_second(),
        code_challenge: pending.code_challenge.clone(),
        code_challenge_method: pending.code_challenge_method.clone(),
        resource: pending.resource.clone(),
        extra: pending.extra.clone(),
    })?;

    let url = pending.answer(&[("code", Some(&code)), ("state", pending.state.as_deref())]);
    away(request, &url)
}

/// The implicit grant's answer: an access token in the redirect's fragment, without a refresh
/// token.
async fn approve_implicit(request: &Request, pending: &Pending, scopes: Vec<String>) -> laravel::Result<Response> {
    let client = Client::find_active(&pending.client_id)
        .await?
        .ok_or_else(|| laravel::abort_with(400, "The client is no longer active."))?;
    let keys = laravel::resolve::<Keys>().await?;
    let grant = Grant {
        resource: pending.resource.clone(),
        ..Grant::new(&client, Some(pending.user_id), scopes)
    };
    let issued = issue(&keys, grant).await?;
    let expires_in = issued.expires_in.to_string();
    let url = pending.answer(&[
        ("access_token", Some(&issued.access_token)),
        ("token_type", Some(issued.token_type)),
        ("expires_in", Some(&expires_in)),
        ("scope", Some(&issued.scope)),
        ("state", pending.state.as_deref()),
    ]);
    away(request, &url)
}

/// Whether the user already granted `client` every scope it asks for, with a token still live.
async fn granted_before(pending: &Pending, client: &Client) -> laravel::Result<bool> {
    let tokens = AccessToken::query()
        .filter(
            AccessToken::user_id.eq(pending.user_id)
                & AccessToken::client_id.eq(client.id)
                & AccessToken::revoked.eq(false)
                & AccessToken::expires_at.is_future(),
        )
        .get()
        .await?;
    if tokens.is_empty() {
        return Ok(false);
    }
    let granted: Vec<String> = tokens.iter().flat_map(|token| token.scopes.iter().cloned()).collect();
    let granted = config().expand(&granted);
    Ok(pending.scopes.iter().all(|scope| granted.contains(scope)))
}

fn query(request: &Request) -> HashMap<String, String> {
    url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
        .into_owned()
        .collect()
}

async fn validate(query: &HashMap<String, String>) -> Result<Pending, Rejection> {
    let param = |name: &str| query.get(name).map(String::as_str).filter(|value| !value.is_empty());

    let client_id = param("client_id").ok_or(Rejection::Page("The request names no client."))?;
    let implicit = param("response_type") == Some("token") && config().implicit_grant;
    let grant = if implicit { IMPLICIT } else { "authorization_code" };
    let client = Client::find_active(client_id)
        .await
        .ok()
        .flatten()
        .filter(|client| client.has_grant_type(grant))
        .ok_or(Rejection::Page(
            "The client is unknown, or may not ask users for access.",
        ))?;

    let (redirect_uri, explicit_redirect) = match param("redirect_uri") {
        Some(requested)
            if client
                .redirect_uris
                .iter()
                .any(|registered| redirect_matches(registered, requested)) =>
        {
            (requested.to_owned(), true)
        }
        Some(_) => return Err(Rejection::Page("The redirect URI isn't one the client registered.")),
        None => match client.redirect_uris.as_slice() {
            [only] => (only.clone(), false),
            _ => {
                return Err(Rejection::Page(
                    "The request must name one of the client's redirect URIs.",
                ));
            }
        },
    };
    let state = param("state").map(str::to_owned);
    let error_page = client.registered
        && config()
            .registration
            .redirect_domains
            .iter()
            .any(|domain| domain == "*");
    let error = |error, description| {
        Pending {
            redirect_uri: redirect_uri.clone(),
            state: state.clone(),
            error_page,
            implicit,
            ..Pending::default()
        }
        .rejection(error, description)
    };

    if !implicit && param("response_type") != Some("code") {
        return Err(error(
            "unsupported_response_type",
            "Only the `code` response type is supported.",
        ));
    }

    let settings = config();
    let mut scopes: Vec<String> = Vec::new();
    for scope in param("scope").unwrap_or_default().split_whitespace() {
        if settings.scope(scope).is_none() {
            return Err(error(
                "invalid_scope",
                "The request asks for a scope that doesn't exist.",
            ));
        }
        if !scopes.iter().any(|known| known == scope) {
            scopes.push(scope.to_owned());
        }
    }
    if scopes.is_empty() {
        scopes.clone_from(&settings.default_scopes);
    }

    let resource = match param("resource") {
        None => None,
        Some(resource) => Some(
            valid_resource(resource)
                .ok_or_else(|| error("invalid_target", "The resource isn't a URL on this application."))?,
        ),
    };

    // The implicit grant has no code for a challenge to bind.
    let code_challenge = param("code_challenge").filter(|_| !implicit).map(str::to_owned);
    let code_challenge_method = match (&code_challenge, param("code_challenge_method")) {
        (None, _) if implicit => None,
        (None, _) if !client.confidential() => {
            return Err(error(
                "invalid_request",
                "Public clients must send a PKCE code challenge.",
            ));
        }
        (None, _) => None,
        (Some(_), Some("S256")) => Some("S256".to_owned()),
        (Some(_), _) => return Err(error("invalid_request", "The code challenge method must be S256.")),
    };
    if code_challenge
        .as_deref()
        .is_some_and(|challenge| !valid_challenge(challenge))
    {
        return Err(error(
            "invalid_request",
            "The code challenge isn't a valid S256 challenge.",
        ));
    }

    Ok(Pending {
        token: laravel::str::random(40),
        user_id: 0,
        client_id: client.id.to_string(),
        redirect_uri,
        explicit_redirect,
        scopes,
        state,
        code_challenge,
        code_challenge_method,
        resource,
        device_code_id: None,
        created_at: now().as_second(),
        implicit,
        error_page,
        extra: crate::extension::Fields::new(),
    })
}

fn reject(request: &Request, rejection: Rejection) -> laravel::Result<Response> {
    match rejection {
        Rejection::Page(message) => Err(laravel::abort_with(400, message)),
        Rejection::Client {
            redirect_uri,
            state,
            error,
            description,
            fragment,
        } => {
            let params = [
                ("error", Some(error)),
                ("error_description", Some(description)),
                ("state", state.as_deref()),
            ];
            let url = if fragment {
                with_fragment(&redirect_uri, &params)
            } else {
                with_query(&redirect_uri, &params)
            };
            away(request, &url)
        }
    }
}

/// A base64url SHA-256 digest: 43 characters, as RFC 7636 makes them.
fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 43
        && challenge
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Whether `requested` is the registered redirect URI. A loopback URI may use any port, as
/// [RFC 8252](https://datatracker.ietf.org/doc/html/rfc8252#section-7.3) asks, since native
/// apps listen on whichever port is free.
pub(crate) fn redirect_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    let (Ok(registered), Ok(requested)) = (url::Url::parse(registered), url::Url::parse(requested)) else {
        return false;
    };
    let loopback =
        |url: &url::Url| url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    loopback(&registered)
        && loopback(&requested)
        && registered.host_str() == requested.host_str()
        && registered.path() == requested.path()
        && registered.query() == requested.query()
}

pub(crate) fn remember(request: &Request, pending: Pending) -> laravel::Result<()> {
    let session = request.session()?;
    let cutoff = now().as_second() - PENDING_LIFETIME;
    let mut all: Vec<Pending> = session.get(PENDING).unwrap_or_default();
    all.retain(|other| other.created_at > cutoff);
    all.push(pending);
    let excess = all.len().saturating_sub(MAX_PENDING);
    all.drain(..excess);
    session.put(PENDING, all);
    Ok(())
}

/// Take the pending request behind a consent screen's `token`, if it's still live, belongs to
/// `user_id`, and is for a device when `device` is set, or else for a redirect.
pub(crate) fn take(request: &Request, token: &str, user_id: i64, device: bool) -> laravel::Result<Option<Pending>> {
    let session = request.session()?;
    let mut all: Vec<Pending> = session.get(PENDING).unwrap_or_default();
    let Some(index) = all.iter().position(|pending| {
        bool::from(pending.token.as_bytes().ct_eq(token.as_bytes())) && pending.device_code_id.is_some() == device
    }) else {
        return Ok(None);
    };
    let pending = all.remove(index);
    session.put(PENDING, all);
    let live = pending.created_at > now().as_second() - PENDING_LIFETIME;
    Ok((live && pending.user_id == user_id).then_some(pending))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_redirects_may_use_any_port() {
        assert!(redirect_matches(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:53682/callback"
        ));
        assert!(redirect_matches("http://localhost:1234/cb", "http://localhost:9999/cb"));
        assert!(!redirect_matches("http://localhost/cb", "http://localhost:9999/other"));
        assert!(!redirect_matches("https://claude.ai/cb", "https://claude.ai:8443/cb"));
        assert!(!redirect_matches("http://127.0.0.1/cb", "http://localhost/cb"));
    }

    #[test]
    fn challenges_are_base64url_digests() {
        assert!(valid_challenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
        assert!(!valid_challenge("too-short"));
        assert!(!valid_challenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM"));
    }
}
