//! The API cookie, which lets the application's own JavaScript call its API without handling
//! tokens, as Laravel Passport's `CreateFreshApiToken` does.

use std::fmt;
use std::marker::PhantomData;

use hmac::{Hmac, KeyInit as _, Mac as _};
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
        let reading = request.method() == laravel::http::Method::GET;
        let user = if reading { request.user::<U>().await? } else { None };
        let csrf = request.session().map(|session| session.token()).ok();
        let response = next.run(request).await;
        let (Some(user), Some(csrf)) = (user, csrf) else {
            return Ok(response);
        };
        let name = config().cookie;
        if sets_cookie(&response, &name) {
            return Ok(response);
        }

        let lifetime = SignedDuration::try_from(*laravel::config().session.lifetime).unwrap_or(SignedDuration::MAX);
        let value = laravel::crypt::encrypt(ApiCookie {
            sub: user.auth_id().to_string(),
            csrf,
            expiry: now().checked_add(lifetime).map_or(i64::MAX, |at| at.as_second()),
        })?;
        Ok(response.with_cookie(laravel::cookie::Cookie::new(name, value).max_age(lifetime)))
    }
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
    // Routes outside the `web` group don't decrypt cookies, so the value may still have
    // `EncryptCookies`' layer around it.
    let payload = laravel::crypt::decrypt::<ApiCookie>(&raw).ok().or_else(|| {
        let inner = decrypt_cookie_value(&settings.cookie, &raw, encrypter)?;
        laravel::crypt::decrypt::<ApiCookie>(&inner).ok()
    });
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
        request
            .header("x-xsrf-token")
            .and_then(|xsrf| decrypt_cookie_value("XSRF-TOKEN", xsrf, encrypter))
    });
    !token.is_empty() && sent.is_some_and(|sent| bool::from(sent.as_bytes().ct_eq(token.as_bytes())))
}

/// A value `EncryptCookies` encrypted for the cookie `name`: Laravel's format, which binds each
/// value to its cookie with an HMAC-SHA1 prefix.
fn decrypt_cookie_value(name: &str, value: &str, encrypter: &Encrypter) -> Option<String> {
    let decrypted = encrypter.decrypt_string(value).ok()?;
    encrypter.keys().find_map(|key| {
        let mut mac = Hmac::<Sha1>::new_from_slice(key).ok()?;
        mac.update(name.as_bytes());
        mac.update(b"v2");
        let prefix: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        decrypted.strip_prefix(&format!("{prefix}|")).map(str::to_owned)
    })
}
