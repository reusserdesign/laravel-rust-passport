//! The API cookie, which lets the application's own JavaScript call its API without handling
//! tokens, as Laravel Passport's `CreateFreshApiToken` does.

use std::fmt;
use std::marker::PhantomData;

use hmac::{Hmac, KeyInit as _, Mac as _};
use laravel::auth::Authenticated;
use laravel::crypt::Encrypter;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::time::SignedDuration;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use subtle::ConstantTimeEq as _;

use crate::OAuthUser;
use crate::config::config;
use crate::guard::Token;
use crate::tokens::now;

/// What the API cookie holds, encrypted with the application's key.
#[derive(Debug, Serialize, Deserialize)]
struct ApiCookie {
    sub: String,
    /// The session's CSRF token, which each API request must repeat in a header, so another site
    /// can't use the cookie.
    csrf: String,
    expiry: i64,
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
    let payload = serde_json::to_string(&ApiCookie {
        sub: user_id.to_string(),
        csrf,
        expiry: now().checked_add(lifetime).map_or(i64::MAX, |at| at.as_second()),
    })?;
    // Encrypted for this cookie's name, so no other value the application encrypts can pass for
    // one.
    let value = encrypt_cookie_value(&name, &payload, encrypter)?;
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
    // The value is encrypted for the cookie, and once more by `EncryptCookies` on routes outside
    // the `web` group, which don't decrypt cookies.
    let mut value = raw;
    let mut payload = None;
    for _ in 0..2 {
        let Some(decrypted) = decrypt_cookie_value(&settings.cookie, &value, encrypter) else {
            break;
        };
        if let Ok(decoded) = serde_json::from_str::<ApiCookie>(&decrypted)
            && !decoded.sub.is_empty()
        {
            payload = Some(decoded);
            break;
        }
        value = decrypted;
    }
    let Some(payload) = payload else {
        return Ok(None);
    };
    if payload.expiry <= now().as_second() {
        return Ok(None);
    }
    if !settings.ignore_csrf_token && !csrf_matches(request, &payload.csrf, encrypter) {
        return Ok(None);
    }
    let Ok(user_id) = payload.sub.parse::<i64>() else {
        return Ok(None);
    };
    Ok(Some(Token {
        id: String::new(),
        client_id: None,
        user_id: Some(user_id),
        scopes: vec![crate::ALL_SCOPES.to_owned()],
        resource: None,
        expires_at: laravel::time::Timestamp::from_second(payload.expiry).unwrap_or(laravel::time::Timestamp::MAX),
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

/// `value` encrypted for the cookie `name`, in Laravel's format, which binds each value to its
/// cookie with an HMAC-SHA1 prefix, as `EncryptCookies` does.
fn encrypt_cookie_value(name: &str, value: &str, encrypter: &Encrypter) -> laravel::Result<String> {
    let prefix =
        cookie_prefix(name, encrypter.key()).ok_or_else(|| laravel::Error::msg("The key can't sign cookies."))?;
    encrypter
        .encrypt_string(&format!("{prefix}{value}"))
        .map_err(|error| laravel::Error::msg(error.to_string()))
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
