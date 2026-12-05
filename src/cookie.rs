//! The API cookie, which lets the application's own JavaScript call its API without handling
//! tokens, as Laravel Passport's `CreateFreshApiToken` does.

use std::fmt;
use std::marker::PhantomData;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use laravel::auth::Authenticated;
use laravel::crypt::Encrypter;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::time::SignedDuration;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::Sha1;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;

use crate::OAuthUser;
use crate::config::config;
use crate::guard::Token;
use crate::tokens::now;

/// What the API cookie holds: a JWT signed with HS256 and the application's key, as Laravel
/// Passport's `ApiTokenCookieFactory` makes it, so a PHP application on the same `APP_KEY` reads
/// ours and this package reads its. `EncryptCookies` encrypts it on its way out.
#[derive(Debug, Serialize, Deserialize)]
struct ApiCookie {
    /// The user's ID, a number as PHP writes it, or a string.
    sub: Value,
    /// The session's CSRF token, which each API request must repeat in a header, so another site
    /// can't use the cookie.
    csrf: String,
    exp: i64,
}

/// Web middleware that gives the signed-in user's browser an API cookie, `laravel_token` unless
/// [`PassportConfig::cookie`](crate::PassportConfig::cookie) renames it, so the application's own
/// JavaScript can call its API without an access token:
///
/// ```ignore
/// .with_middleware(|middleware, _| {
///     middleware.web(|web| {
///         web.append(passport::CreateFreshApiToken::<User>::new());
///     });
/// })
/// ```
///
/// [`TokenGuard`](crate::TokenGuard) and [`Scopes`](crate::Scopes) accept the cookie on requests
/// that also carry the session's CSRF token, in an `X-CSRF-TOKEN` header or the `X-XSRF-TOKEN`
/// header that Axios sends from the `XSRF-TOKEN` cookie. Such a request acts for its user with
/// every scope, as the user would in the application itself. The cookie lasts as long as a
/// session.
pub struct CreateFreshApiToken<U>(PhantomData<fn() -> U>);

impl<U> CreateFreshApiToken<U> {
    #[must_use]
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Default for CreateFreshApiToken<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> Clone for CreateFreshApiToken<U> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<U> fmt::Debug for CreateFreshApiToken<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CreateFreshApiToken")
    }
}

impl<U: OAuthUser> Middleware for CreateFreshApiToken<U> {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let name = config().cookie;
        let Some(csrf) = request.session().map(|session| session.token()).ok() else {
            return Ok(next.run(request).await);
        };
        if request.method() != laravel::http::Method::GET {
            return Ok(next.run(request).await);
        }
        let user = request.user::<U>().await?;
        let had_cookie = request.cookie(&name).is_some();
        let encrypter = request.encrypter()?.clone();
        let response = next.run(request).await;
        if sets_cookie(&response, &name) {
            return Ok(response);
        }
        // Signed out, such as after logging out: the cookie goes too.
        let Some(user) = user else {
            return Ok(if had_cookie {
                response.without_cookie(name)
            } else {
                response
            });
        };

        Ok(response.with_cookie(fresh_cookie(user.auth_id(), csrf, &encrypter)?))
    }
}

/// A new API cookie for `user_id`, bound to the session's CSRF token `csrf`.
fn fresh_cookie(user_id: i64, csrf: String, encrypter: &Encrypter) -> laravel::Result<laravel::cookie::Cookie> {
    let name = config().cookie;
    let lifetime = SignedDuration::try_from(*laravel::config().session.lifetime).unwrap_or(SignedDuration::MAX);
    let value = sign(
        &ApiCookie {
            sub: Value::from(user_id),
            csrf,
            exp: now().checked_add(lifetime).map_or(i64::MAX, |at| at.as_second()),
        },
        encrypter.key(),
    )?;
    Ok(laravel::cookie::Cookie::new(name, value).max_age(lifetime))
}

/// `POST /oauth/token/refresh`: a fresh API cookie for the signed-in user, for JavaScript that
/// keeps a page open longer than the cookie lasts, as Laravel Passport's
/// `TransientTokenController` gives.
pub async fn refresh<U: OAuthUser>(user: Authenticated<U>, request: Request) -> laravel::Result<Response> {
    let csrf = request.session()?.token();
    let cookie = fresh_cookie(user.auth_id(), csrf, request.encrypter()?)?;
    Ok(Response::new("Refreshed.").with_cookie(cookie))
}

fn sets_cookie(response: &Response, name: &str) -> bool {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.split_once('=').is_some_and(|(sent, _)| sent.trim() == name))
}

/// The token the request's API cookie stands for, when the request also carries the CSRF token
/// the cookie was made with.
pub(crate) fn cookie_token(request: &Request) -> laravel::Result<Option<Token>> {
    let settings = config();
    let Some(raw) = request.cookie(&settings.cookie) else {
        return Ok(None);
    };
    let encrypter = request.encrypter()?;
    // Routes in the `web` group decrypt cookies; outside it, the value still has
    // `EncryptCookies`' layer around the JWT.
    let payload = verify(&raw, encrypter).or_else(|| {
        let jwt = decrypt_cookie_value(&settings.cookie, &raw, encrypter)?;
        verify(&jwt, encrypter)
    });
    let Some(payload) = payload else {
        return Ok(None);
    };
    if payload.exp <= now().as_second() {
        return Ok(None);
    }
    if !settings.ignore_csrf_token && !csrf_matches(request, &payload.csrf, encrypter) {
        return Ok(None);
    }
    let user_id = match &payload.sub {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.parse::<i64>().ok(),
        _ => None,
    };
    let Some(user_id) = user_id else {
        return Ok(None);
    };
    Ok(Some(Token {
        id: String::new(),
        client_id: None,
        user_id: Some(user_id),
        scopes: vec![crate::ALL_SCOPES.to_owned()],
        resource: None,
        expires_at: laravel::time::Timestamp::from_second(payload.exp).unwrap_or(laravel::time::Timestamp::MAX),
        transient: true,
    }))
}

/// Whether the request carries the CSRF token, as the CSRF middleware reads it from headers.
fn csrf_matches(request: &Request, token: &str, encrypter: &Encrypter) -> bool {
    let sent = request.header("x-csrf-token").map(str::to_owned).or_else(|| {
        // Applications that don't encrypt `XSRF-TOKEN` send it as it is.
        request
            .header("x-xsrf-token")
            .map(|xsrf| decrypt_cookie_value("XSRF-TOKEN", xsrf, encrypter).unwrap_or_else(|| xsrf.to_owned()))
    });
    !token.is_empty() && sent.is_some_and(|sent| bool::from(sent.as_bytes().ct_eq(token.as_bytes())))
}

/// `claims` as an HS256 JWT signed with `key`, as firebase/php-jwt encodes them.
fn sign(claims: &ApiCookie, key: &[u8]) -> laravel::Result<String> {
    let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"HS256"}"#);
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let input = format!("{header}.{body}");
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).map_err(|_| laravel::Error::msg("The key can't sign cookies."))?;
    mac.update(input.as_bytes());
    Ok(format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    ))
}

/// The claims of an HS256 JWT that one of the application's keys signed.
fn verify(token: &str, encrypter: &Encrypter) -> Option<ApiCookie> {
    let (input, signature) = token.rsplit_once('.')?;
    let (header, body) = input.split_once('.')?;
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).ok()?).ok()?;
    if header.get("alg").and_then(Value::as_str) != Some("HS256") {
        return None;
    }
    let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
    let signed = encrypter.keys().any(|key| {
        Hmac::<Sha256>::new_from_slice(key).is_ok_and(|mut mac| {
            mac.update(input.as_bytes());
            bool::from(mac.finalize().into_bytes().as_slice().ct_eq(&signature))
        })
    });
    if !signed {
        return None;
    }
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()
}

/// A value encrypted for the cookie `name`, as [`encrypt_cookie_value`] and `EncryptCookies` do.
fn decrypt_cookie_value(name: &str, value: &str, encrypter: &Encrypter) -> Option<String> {
    let decrypted = encrypter.decrypt_string(value).ok()?;
    encrypter.keys().find_map(|key| {
        let prefix = cookie_prefix(name, key)?;
        decrypted.strip_prefix(&prefix).map(str::to_owned)
    })
}

fn cookie_prefix(name: &str, key: &[u8]) -> Option<String> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).ok()?;
    mac.update(name.as_bytes());
    mac.update(b"v2");
    let digest: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(format!("{digest}|"))
}
