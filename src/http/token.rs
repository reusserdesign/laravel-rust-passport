//! `POST /oauth/token` and `POST /oauth/revoke`: clients exchange codes and refresh tokens for
//! access tokens, get tokens for themselves, and give tokens back.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::container::Inject;
use laravel::http::{Json, Request, Response, StatusCode};
use laravel::model::update;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::config::config;
use crate::keys::Keys;
use crate::models::{AccessToken, AuthCode, Client, RefreshToken};
use crate::payloads::{AuthCodePayload, RefreshTokenPayload, open};
use crate::tokens::{Grant, issue, now, revoke_access_token, revoke_grant, valid_resource};

/// An OAuth error response ([RFC 6749 §5.2](https://datatracker.ietf.org/doc/html/rfc6749#section-5.2)).
#[derive(Debug)]
pub(crate) struct OAuthError {
    status: StatusCode,
    error: &'static str,
    description: &'static str,
    basic_challenge: bool,
}

impl OAuthError {
    pub(crate) const fn new(error: &'static str, description: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error,
            description,
            basic_challenge: false,
        }
    }

    const fn invalid_client(basic: bool) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "invalid_client",
            description: "Client authentication failed.",
            basic_challenge: basic,
        }
    }

    pub(crate) const fn invalid_grant(description: &'static str) -> Self {
        Self::new("invalid_grant", description)
    }

    /// Too many failed attempts, as a `429`.
    pub(crate) const fn too_many(error: &'static str) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            error,
            description: "Too many failed attempts. Try again in a minute.",
            basic_challenge: false,
        }
    }

    pub(crate) fn into_response(self) -> Response {
        let response = no_store(
            Response::new(Json(
                json!({ "error": self.error, "error_description": self.description }),
            ))
            .with_status(self.status),
        );
        if self.basic_challenge {
            return response.with_header("www-authenticate", "Basic realm=\"oauth\"");
        }
        response
    }
}

pub(crate) fn no_store(response: Response) -> Response {
    response
        .with_header("cache-control", "no-store")
        .with_header("pragma", "no-cache")
}

#[laravel::input]
#[derive(Default)]
pub struct TokenRequest {
    pub(crate) grant_type: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) client_secret: Option<String>,
    pub(crate) code: Option<String>,
    pub(crate) redirect_uri: Option<String>,
    pub(crate) code_verifier: Option<String>,
    pub(crate) refresh_token: Option<String>,
    pub(crate) device_code: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) password: Option<laravel::hash::Password>,
    pub(crate) scope: Option<String>,
    pub(crate) resource: Option<String>,
}

/// `POST /oauth/token`
pub async fn store(keys: Inject<Keys>, request: Request) -> laravel::Result<Response> {
    let input: TokenRequest = request.parse().unwrap_or_default();
    match exchange(&request, &input, &keys).await? {
        Ok(response) => Ok(response),
        Err(error) => Ok(error.into_response()),
    }
}

async fn exchange(
    request: &Request,
    input: &TokenRequest,
    keys: &Keys,
) -> laravel::Result<Result<Response, OAuthError>> {
    let client = match authenticate(request, input).await? {
        Ok(client) => client,
        Err(error) => return Ok(Err(error)),
    };
    let issued = match input.grant_type.as_deref() {
        Some("authorization_code") => authorization_code(&client, input, keys).await?,
        Some("refresh_token") => refresh_token(&client, input, keys).await?,
        Some("client_credentials") => client_credentials(&client, input, keys).await?,
        Some(super::device::DEVICE_CODE) => super::device::exchange(&client, input, keys).await?,
        Some(crate::clients::PASSWORD) if config().password_grant => {
            super::password::exchange(request, &client, input, keys).await?
        }
        Some(_) => Err(OAuthError::new(
            "unsupported_grant_type",
            "The grant type isn't supported.",
        )),
        None => Err(OAuthError::new("invalid_request", "The request names no grant type.")),
    };
    let mut issued = match issued {
        Ok(issued) => issued,
        Err(error) => return Ok(Err(error)),
    };
    let fields = crate::extension::token_response_fields(&crate::extension::IssuedToken {
        grant_type: input.grant_type.as_deref().unwrap_or_default(),
        client: &client,
        user_id: issued.record.user_id,
        scopes: &issued.record.scopes,
        access_token: &issued.access_token,
        expires_in: issued.expires_in,
        authorization: &issued.authorization,
        keys,
    })
    .await?;
    issued.extra.extend(
        fields
            .into_iter()
            .filter(|(name, _)| !RESERVED_FIELDS.contains(&name.as_str())),
    );
    Ok(Ok(no_store(Response::new(Json(issued)))))
}

/// The fields of a token response that extensions can't replace.
const RESERVED_FIELDS: [&str; 5] = ["token_type", "expires_in", "access_token", "refresh_token", "scope"];

pub(crate) type Granted = laravel::Result<Result<crate::tokens::Issued, OAuthError>>;

async fn authorization_code(client: &Client, input: &TokenRequest, keys: &Keys) -> Granted {
    if !client.has_grant_type("authorization_code") {
        return Ok(Err(unauthorized_client()));
    }
    let Some(code) = input.code.as_deref().filter(|code| !code.is_empty()) else {
        return Ok(Err(OAuthError::new("invalid_request", "The request has no code.")));
    };
    let Some(payload) = open::<AuthCodePayload>(code)? else {
        return Ok(Err(OAuthError::invalid_grant("The authorization code is invalid.")));
    };
    if payload.client_id != client.id.to_string() {
        return Ok(Err(OAuthError::invalid_grant("The authorization code is invalid.")));
    }
    if payload.expire_time <= now().as_second() {
        return Ok(Err(OAuthError::invalid_grant("The authorization code has expired.")));
    }
    let Some(record) = AuthCode::find(payload.auth_code_id.clone())
        .await?
        .filter(|record| record.client_id == client.id)
    else {
        return Ok(Err(OAuthError::invalid_grant("The authorization code is invalid.")));
    };
    if let Some(registered) = &payload.redirect_uri
        && input.redirect_uri.as_ref() != Some(registered)
    {
        return Ok(Err(OAuthError::invalid_grant(
            "The redirect URI doesn't match the authorization request.",
        )));
    }
    // A verifier for a code without a challenge means the code isn't the one the client asked
    // for, as in a code injection (RFC 9700 §2.1.1).
    if payload.code_challenge.is_none()
        && input
            .code_verifier
            .as_deref()
            .is_some_and(|verifier| !verifier.is_empty())
    {
        return Ok(Err(OAuthError::invalid_grant(
            "The authorization request had no PKCE code challenge.",
        )));
    }
    if let Some(challenge) = &payload.code_challenge {
        let Some(verifier) = input.code_verifier.as_deref() else {
            return Ok(Err(OAuthError::new(
                "invalid_request",
                "The request has no PKCE code verifier.",
            )));
        };
        if !pkce_matches(challenge, verifier) {
            return Ok(Err(OAuthError::invalid_grant(
                "The PKCE code verifier doesn't match the challenge.",
            )));
        }
    }

    // Spending the code and checking that it was unspent is one statement, so two requests
    // racing with one code can't both win.
    let spent = update!(AuthCode::query().filter(AuthCode::id.eq(&record.id) & AuthCode::revoked.eq(false)) {
        revoked: true,
    })
    .await?;
    if spent == 0 {
        // A code used twice may have been stolen, so the tokens it bought go too
        // (RFC 6749 §4.1.2).
        revoke_grant(record.user_id, client.id).await?;
        return Ok(Err(OAuthError::invalid_grant(
            "The authorization code has already been used.",
        )));
    }

    let resource = match bound_resource(payload.resource.as_deref(), input) {
        Ok(resource) => resource,
        Err(error) => return Ok(Err(error)),
    };
    let grant = Grant {
        resource,
        refresh: client.has_grant_type("refresh_token"),
        ..Grant::new(client, Some(record.user_id), record.scopes.0)
    };
    let mut issued = issue(keys, grant).await?;
    issued.authorization = payload.extra;
    Ok(Ok(issued))
}

async fn refresh_token(client: &Client, input: &TokenRequest, keys: &Keys) -> Granted {
    if !client.has_grant_type("refresh_token") {
        return Ok(Err(unauthorized_client()));
    }
    let Some(token) = input.refresh_token.as_deref().filter(|token| !token.is_empty()) else {
        return Ok(Err(OAuthError::new(
            "invalid_request",
            "The request has no refresh token.",
        )));
    };
    let record = match open::<RefreshTokenPayload>(token)? {
        Some(payload) => {
            if payload.client_id != client.id.to_string() {
                return Ok(Err(OAuthError::invalid_grant("The refresh token is invalid.")));
            }
            if payload.expire_time <= now().as_second() {
                return Ok(Err(OAuthError::invalid_grant("The refresh token has expired.")));
            }
            RefreshToken::find(payload.refresh_token_id).await?
        }
        None => legacy_refresh_token(token).await?,
    };
    let Some(record) = record else {
        return Ok(Err(OAuthError::invalid_grant("The refresh token is invalid.")));
    };
    if record.expires_at <= now() {
        return Ok(Err(OAuthError::invalid_grant("The refresh token has expired.")));
    }
    let Some(access) = AccessToken::find(record.access_token_id.clone())
        .await?
        .filter(|access| access.client_id == client.id)
    else {
        return Ok(Err(OAuthError::invalid_grant("The refresh token is invalid.")));
    };

    let scopes = match input.scope.as_deref().map(str::split_whitespace) {
        None => access.scopes.0.clone(),
        Some(requested) => {
            let allowed = config().expand(&access.scopes);
            let requested: Vec<String> = requested.map(str::to_owned).collect();
            if requested.iter().any(|scope| !allowed.contains(scope)) {
                return Ok(Err(OAuthError::new("invalid_scope", "A refresh can't add scopes.")));
            }
            if requested.is_empty() {
                access.scopes.0.clone()
            } else {
                requested
            }
        }
    };

    let resource = match bound_resource(access.resource.as_deref(), input) {
        Ok(resource) => resource,
        Err(error) => return Ok(Err(error)),
    };

    let rotated =
        update!(RefreshToken::query().filter(RefreshToken::id.eq(&record.id) & RefreshToken::revoked.eq(false)) {
            revoked: true,
        })
        .await?;
    if rotated == 0 {
        // Each refresh token works once. When a spent one comes back, someone has a copy, so
        // the whole grant ends and the user connects again.
        if let Some(user_id) = access.user_id {
            revoke_grant(user_id, client.id).await?;
        }
        return Ok(Err(OAuthError::invalid_grant(
            "The refresh token has already been used.",
        )));
    }
    revoke_access_token(&access.id).await?;

    let grant = Grant {
        resource,
        refresh: true,
        ..Grant::new(client, access.user_id, scopes)
    };
    Ok(Ok(issue(keys, grant).await?))
}

async fn client_credentials(client: &Client, input: &TokenRequest, keys: &Keys) -> Granted {
    if !client.confidential() || !client.has_grant_type("client_credentials") {
        return Ok(Err(unauthorized_client()));
    }
    let scopes = match requested_scopes(input.scope.as_deref()) {
        Ok(scopes) => scopes,
        Err(error) => return Ok(Err(error)),
    };
    let resource = match bound_resource(None, input) {
        Ok(resource) => resource,
        Err(error) => return Ok(Err(error)),
    };
    let grant = Grant {
        resource,
        ..Grant::new(client, None, scopes)
    };
    Ok(Ok(issue(keys, grant).await?))
}

/// A refresh token as version 0.2 of this package issued it: a random secret, kept as its
/// SHA-256 hash. Refreshing one issues a token in Laravel Passport's format.
async fn legacy_refresh_token(token: &str) -> laravel::Result<Option<RefreshToken>> {
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Ok(None);
    }
    let digest = Sha256::digest(token.as_bytes());
    let id: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    RefreshToken::find(id).await
}

/// The scopes a token request asks for, each a registered one, or the default scopes when it
/// names none.
pub(crate) fn requested_scopes(scope: Option<&str>) -> Result<Vec<String>, OAuthError> {
    let settings = config();
    let scopes: Vec<String> = scope
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if scopes.iter().any(|scope| settings.scope(scope).is_none()) {
        return Err(OAuthError::new(
            "invalid_scope",
            "The request asks for a scope that doesn't exist.",
        ));
    }
    if scopes.is_empty() {
        return Ok(settings.default_scopes);
    }
    Ok(scopes)
}

/// The resource the new token is for: the one the grant is bound to, which a token request may
/// repeat but not change, or else the one the request names.
pub(crate) fn bound_resource(granted: Option<&str>, input: &TokenRequest) -> Result<Option<String>, OAuthError> {
    let requested = match input.resource.as_deref().filter(|resource| !resource.is_empty()) {
        None => None,
        Some(resource) => Some(valid_resource(resource).ok_or(OAuthError::new(
            "invalid_target",
            "The resource isn't a URL on this application.",
        ))?),
    };
    match (granted, requested) {
        (Some(granted), Some(requested)) if granted != requested => Err(OAuthError::new(
            "invalid_target",
            "The resource isn't the one the grant is for.",
        )),
        (Some(granted), _) => Ok(Some(granted.to_owned())),
        (None, requested) => Ok(requested),
    }
}

pub(crate) fn unauthorized_client() -> OAuthError {
    OAuthError::new("unauthorized_client", "The client may not use this grant type.")
}

fn pkce_matches(challenge: &str, verifier: &str) -> bool {
    let valid = (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'));
    let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    valid && bool::from(digest.as_bytes().ct_eq(challenge.as_bytes()))
}

/// The client the request authenticates as: by HTTP Basic, by `client_secret` in the body, or,
/// for a public client, by `client_id` alone.
pub(crate) async fn authenticate(
    request: &Request,
    input: &TokenRequest,
) -> laravel::Result<Result<Client, OAuthError>> {
    let basic = request
        .header("authorization")
        .and_then(|header| header.strip_prefix("Basic "))
        .and_then(|encoded| STANDARD.decode(encoded.trim()).ok())
        .and_then(|decoded| String::from_utf8(decoded).ok())
        .and_then(|decoded| {
            let (id, secret) = decoded.split_once(':')?;
            Some((form_decode(id), form_decode(secret)))
        });
    let used_basic = basic.is_some();
    let (id, secret) = match basic {
        Some((id, secret)) => (Some(id), Some(secret)),
        None => (input.client_id.clone(), input.client_secret.clone()),
    };

    let Some(id) = id.filter(|id| !id.is_empty()) else {
        return Ok(Err(OAuthError::invalid_client(used_basic)));
    };
    let Some(client) = Client::find_active(&id).await? else {
        return Ok(Err(OAuthError::invalid_client(used_basic)));
    };
    let Some(hash) = &client.secret else {
        return Ok(Ok(client));
    };

    // Each check is a bcrypt hash, so failed ones are limited for each client and address,
    // rather than for the address alone, which hosted clients share.
    let key = format!("passport.client-auth:{}:{}", client.id, request.ip());
    let quota = laravel::rate_limit::check(&key, FAILED_CLIENT_AUTH_LIMIT).await?;
    if quota.is_err() {
        return Ok(Err(OAuthError {
            status: StatusCode::TOO_MANY_REQUESTS,
            error: "invalid_client",
            description: "Too many failed attempts. Try again in a minute.",
            basic_challenge: used_basic,
        }));
    }
    let presented = secret.unwrap_or_default();
    if presented.is_empty() || !laravel::hash::check(&presented, hash).await {
        // Reaching the limit is the next request's answer, not this one's.
        laravel::rate_limit::hit(&key, FAILED_CLIENT_AUTH_LIMIT).await?;
        return Ok(Err(OAuthError::invalid_client(used_basic)));
    }
    Ok(Ok(client))
}

/// How many wrong secrets a client may get from one address.
const FAILED_CLIENT_AUTH_LIMIT: laravel::rate_limit::Limit = laravel::rate_limit::Limit::per_minute(10);

/// HTTP Basic credentials are form-encoded first ([RFC 6749 §2.3.1](https://datatracker.ietf.org/doc/html/rfc6749#section-2.3.1)).
fn form_decode(value: &str) -> String {
    url::form_urlencoded::parse(format!("v={value}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

#[laravel::input]
#[derive(Default)]
pub struct RevokeRequest {
    token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

/// `POST /oauth/revoke` ([RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009)): a client
/// gives back an access or refresh token it holds. Unknown tokens succeed too, as the RFC asks.
pub async fn revoke(keys: Inject<Keys>, request: Request) -> laravel::Result<Response> {
    let input: RevokeRequest = request.parse().unwrap_or_default();
    let credentials = TokenRequest {
        client_id: input.client_id.clone(),
        client_secret: input.client_secret.clone(),
        ..TokenRequest::default()
    };
    let client = match authenticate(&request, &credentials).await? {
        Ok(client) => client,
        Err(error) => return Ok(error.into_response()),
    };
    let Some(token) = input.token.as_deref().filter(|token| !token.is_empty()) else {
        return Ok(OAuthError::new("invalid_request", "The request has no token.").into_response());
    };

    let jti = keys
        .verify(token, now().as_second())
        .and_then(|claims| claims.get("jti").and_then(|jti| jti.as_str().map(str::to_owned)));
    if let Some(jti) = jti {
        if let Some(access) = AccessToken::find(jti).await?
            && access.client_id == client.id
        {
            revoke_access_token(&access.id).await?;
        }
    } else if let Some(record) = match open::<RefreshTokenPayload>(token)? {
        Some(payload) => RefreshToken::find(payload.refresh_token_id).await?,
        None => legacy_refresh_token(token).await?,
    } && let Some(access) = AccessToken::find(record.access_token_id.clone()).await?
        && access.client_id == client.id
    {
        revoke_access_token(&access.id).await?;
    }

    Ok(no_store(Response::new(Json(json!({})))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_checks_the_verifier_against_the_s256_challenge() {
        // The example from RFC 7636, appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        assert!(pkce_matches(challenge, verifier));
        assert!(!pkce_matches(challenge, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXK"));
        assert!(!pkce_matches(challenge, "short"));
    }

    #[test]
    fn basic_credentials_are_form_decoded() {
        assert_eq!(form_decode("a%3Ab+c"), "a:b c");
    }
}
