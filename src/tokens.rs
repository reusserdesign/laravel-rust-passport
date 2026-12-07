//! Issuing and revoking tokens.

use laravel::model::create;
use laravel::time::{SignedDuration, Timestamp};
use serde::Serialize;
use serde_json::json;

use crate::config::config;
use crate::events::{AccessTokenCreated, RefreshTokenCreated, revoke_tokens};
use crate::keys::Keys;
use crate::models::{AccessToken, Client, JsonText, RefreshToken};
use crate::payloads::{RefreshTokenPayload, seal};

/// The token endpoint's successful answer.
#[derive(Debug, Serialize)]
pub(crate) struct Issued {
    pub token_type: &'static str,
    pub expires_in: i64,
    pub access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub scope: String,
    /// The access token's record.
    #[serde(skip)]
    pub record: AccessToken,
    /// What the authorization code carried for [extensions](crate::extension::Extension).
    #[serde(skip)]
    pub authorization: crate::extension::Fields,
    /// Fields extensions add to the answer, such as `id_token`.
    #[serde(flatten)]
    pub extra: crate::extension::Fields,
}

/// A random secret for a code or token: 64 letters and digits, about 380 bits.
pub(crate) fn secret() -> String {
    laravel::str::random(64)
}

/// A record's identifier, as league/oauth2-server makes them: 40 random bytes as 80 hex
/// characters.
pub(crate) fn identifier() -> String {
    let mut bytes = [0u8; 40];
    getrandom::fill(&mut bytes).expect("the operating system couldn't provide random bytes");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn now() -> Timestamp {
    laravel::now().timestamp()
}

pub(crate) fn after(lifetime: SignedDuration) -> Timestamp {
    now().checked_add(lifetime).unwrap_or(Timestamp::MAX)
}

/// The issuer: `PASSPORT_ISSUER`, or the application's URL.
pub(crate) fn issuer() -> String {
    config()
        .issuer
        .unwrap_or_else(|| laravel::config().app.url.clone())
        .trim_end_matches('/')
        .to_owned()
}

/// The application's URL, without a trailing slash.
fn app_url() -> String {
    laravel::config().app.url.trim_end_matches('/').to_owned()
}

/// A resource indicator ([RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)) a client may
/// ask a token for: an absolute URL on this application without a fragment, such as an MCP
/// server's. Tokens are never issued for another site's resources, which could trust this
/// server's keys too. Returned without a trailing slash.
pub(crate) fn valid_resource(resource: &str) -> Option<String> {
    let url = url::Url::parse(resource).ok()?;
    if url.fragment().is_some() || !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let resource = resource.trim_end_matches('/');
    let app = app_url();
    (resource == app || resource.starts_with(&format!("{app}/"))).then(|| resource.to_owned())
}

/// The resource a request is for: the application's URL and the request's path, the way
/// protected resource metadata names it.
pub(crate) fn resource_of(request: &laravel::http::Request) -> String {
    format!("{}{}", app_url(), request.path().trim_end_matches('/'))
}

/// What a new access token is for.
pub(crate) struct Grant<'a> {
    pub client: &'a Client,
    /// The user the token acts for, or `None` for the client itself.
    pub user_id: Option<i64>,
    pub scopes: Vec<String>,
    pub resource: Option<String>,
    /// Whether a refresh token comes with it.
    pub refresh: bool,
    /// A personal access token's name.
    pub name: Option<String>,
    /// How long the token lasts, the access token lifetime unless set.
    pub lifetime: Option<SignedDuration>,
}

impl<'a> Grant<'a> {
    pub(crate) const fn new(client: &'a Client, user_id: Option<i64>, scopes: Vec<String>) -> Self {
        Self {
            client,
            user_id,
            scopes,
            resource: None,
            refresh: false,
            name: None,
            lifetime: None,
        }
    }
}

/// Issue an access token for `grant`, with a refresh token when it asks for one.
pub(crate) async fn issue(keys: &Keys, grant: Grant<'_>) -> laravel::Result<Issued> {
    let settings = config();
    let Grant {
        client,
        user_id,
        scopes,
        resource,
        refresh,
        name,
        lifetime,
    } = grant;
    let id = identifier();
    let issued_at = now();
    let expires_at = after(lifetime.unwrap_or(settings.access_token_lifetime));

    let record = create!(AccessToken {
        id: id.clone(),
        user_id: user_id,
        client_id: client.id,
        name: name,
        scopes: JsonText(scopes.clone()),
        resource: resource.clone(),
        revoked: false,
        expires_at: expires_at,
    })
    .await?;

    let mut claims = json!({
        "iss": issuer(),
        "aud": resource.unwrap_or_else(|| client.id.to_string()),
        "client_id": client.id.to_string(),
        "jti": id,
        "iat": issued_at.as_second(),
        "nbf": issued_at.as_second(),
        "exp": expires_at.as_second(),
        "scopes": scopes,
    });
    if let Some(user_id) = user_id {
        claims["sub"] = json!(user_id.to_string());
    }

    laravel::event::dispatch(AccessTokenCreated {
        token_id: id.clone(),
        user_id,
        client_id: client.id,
    })
    .await?;

    let refresh_token = if refresh {
        let refresh_token_id = identifier();
        let refresh_expires_at = after(settings.refresh_token_lifetime);
        create!(RefreshToken {
            id: refresh_token_id.clone(),
            access_token_id: id.clone(),
            revoked: false,
            expires_at: refresh_expires_at,
        })
        .await?;
        let token = seal(&RefreshTokenPayload {
            client_id: client.id.to_string(),
            refresh_token_id: refresh_token_id.clone(),
            access_token_id: id.clone(),
            scopes: scopes.clone(),
            user_id: user_id.map(|id| id.to_string()),
            expire_time: refresh_expires_at.as_second(),
        })?;
        laravel::event::dispatch(RefreshTokenCreated {
            refresh_token_id,
            access_token_id: id.clone(),
        })
        .await?;
        Some(token)
    } else {
        None
    };

    Ok(Issued {
        token_type: "Bearer",
        expires_in: expires_at.as_second() - issued_at.as_second(),
        access_token: keys.sign(&claims)?,
        refresh_token,
        scope: scopes.join(" "),
        record,
        authorization: crate::extension::Fields::new(),
        extra: crate::extension::Fields::new(),
    })
}

/// Issue an access token for `client`, acting for `user_id`, or for the client itself when
/// `None`, with `scopes`, each a registered one. It skips every grant's checks: it's for tests,
/// such as [`testing`](crate::testing)'s helpers, and for trusted code that has already decided
/// the token is due. It never grants [`ALL_SCOPES`](crate::ALL_SCOPES), which only
/// [`create_token`](crate::create_token) may.
///
/// # Errors
///
/// Fails for a scope that isn't registered, and when the signing key or the database does.
pub async fn issue_token(
    client: &Client,
    user_id: Option<i64>,
    scopes: impl IntoIterator<Item = impl Into<String>>,
) -> laravel::Result<String> {
    let keys = laravel::resolve::<Keys>().await?;
    let scopes: Vec<String> = scopes.into_iter().map(Into::into).collect();
    let settings = config();
    if let Some(unknown) = scopes.iter().find(|scope| settings.scope(scope).is_none()) {
        return Err(laravel::Error::msg(format!("The scope \"{unknown}\" doesn't exist.")));
    }
    Ok(issue(&keys, Grant::new(client, user_id, scopes)).await?.access_token)
}

/// Revoke an access token and the refresh tokens that could replace it.
pub(crate) async fn revoke_access_token(id: &str) -> laravel::Result<()> {
    revoke_tokens(AccessToken::query().filter(AccessToken::id.eq(id))).await?;
    Ok(())
}

/// Revoke every token `user_id` granted `client`, so the client loses access at once.
pub(crate) async fn revoke_grant(user_id: i64, client: laravel::str::Uuid) -> laravel::Result<u64> {
    revoke_tokens(AccessToken::query().filter(AccessToken::user_id.eq(user_id) & AccessToken::client_id.eq(client)))
        .await
}
