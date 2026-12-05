//! The device authorization grant ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628)),
//! for devices without a browser or keyboard, such as a TV or a CLI: the device shows a code, and
//! its user approves it on another device.

use laravel::auth::Authenticated;
use laravel::http::{Json, Request, Response};
use laravel::inertia::{self, props};
use laravel::model::{create, update};
use serde_json::{Value, json};

use super::authorize::{Decision, Pending, chosen_scopes, consent_screen, expired, remember, take};
use super::token::{Granted, OAuthError, TokenRequest, authenticate, no_store, requested_scopes, unauthorized_client};
use crate::OAuthUser;
use crate::config::config;
use crate::keys::Keys;
use crate::models::JsonText;
use crate::models::{Client, DeviceCode};
use crate::tokens::{Grant, after, identifier, issue, now};

/// The device authorization grant's grant type.
pub const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The letters of user codes: no vowels, so codes spell no words, and none easily misread for
/// another.
const USER_CODE_ALPHABET: &str = "BCDFGHJKLMNPQRSTVWXZ";

const USER_CODE_LENGTH: usize = 8;

#[laravel::input]
#[derive(Default)]
pub struct DeviceRequest {
    client_id: Option<String>,
    client_secret: Option<String>,
    scope: Option<String>,
}

/// `POST /oauth/device/code`: a device starts the flow, and gets a code to poll with and one for
/// its user to type in.
pub async fn store(request: Request) -> laravel::Result<Response> {
    let input: DeviceRequest = request.parse().unwrap_or_default();
    let credentials = TokenRequest {
        client_id: input.client_id.clone(),
        client_secret: input.client_secret.clone(),
        ..TokenRequest::default()
    };
    let client = match authenticate(&request, &credentials).await? {
        Ok(client) => client,
        Err(error) => return Ok(error.into_response()),
    };
    if !client.has_grant_type(DEVICE_CODE) {
        return Ok(unauthorized_client().into_response());
    }
    let scopes = match requested_scopes(input.scope.as_deref()) {
        Ok(scopes) => scopes,
        Err(error) => return Ok(error.into_response()),
    };

    // User codes are short, so one may already be pending: try another.
    let mut user_code = new_user_code();
    let mut attempts = 0;
    while DeviceCode::query()
        .filter(DeviceCode::user_code.eq(&user_code))
        .exists()
        .await?
    {
        attempts += 1;
        if attempts == 5 {
            return Err(laravel::abort_with(503, "No user code is free. Try again."));
        }
        user_code = new_user_code();
    }

    let settings = config();
    // Kept as is, as Laravel Passport keeps it. It's 320 random bits and lives ten minutes.
    let device_code = identifier();
    create!(DeviceCode {
        id: device_code.clone(),
        client_id: client.id,
        user_code: user_code.clone(),
        scopes: JsonText(scopes),
        revoked: false,
        expires_at: after(settings.device_code_lifetime),
    })
    .await?;

    let verification = laravel::url::to("/oauth/device");
    let user_code = format_user_code(&user_code);
    let complete = super::with_query(&verification, &[("user_code", Some(&user_code))]);
    Ok(no_store(Response::new(Json(json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": verification,
        "verification_uri_complete": complete,
        "expires_in": settings.device_code_lifetime.as_secs(),
        "interval": settings.device_polling_interval.as_secs(),
    })))))
}

/// The token request a device polls with until its user approves or denies it.
pub(crate) async fn exchange(client: &Client, input: &TokenRequest, keys: &Keys) -> Granted {
    if !client.has_grant_type(DEVICE_CODE) {
        return Ok(Err(unauthorized_client()));
    }
    let Some(device_code) = input.device_code.as_deref().filter(|code| !code.is_empty()) else {
        return Ok(Err(OAuthError::new(
            "invalid_request",
            "The request has no device code.",
        )));
    };
    let Some(code) = DeviceCode::find(device_code.to_owned())
        .await?
        .filter(|code| code.client_id == client.id)
    else {
        return Ok(Err(OAuthError::invalid_grant("The device code is invalid.")));
    };

    let current = now();
    match (code.revoked, code.user_approved_at) {
        (true, None) => return Ok(Err(OAuthError::new("access_denied", "The user denied the request."))),
        (true, Some(_)) => return Ok(Err(OAuthError::invalid_grant("The device code has already been used."))),
        _ if code.expires_at <= current => {
            return Ok(Err(OAuthError::new("expired_token", "The device code has expired.")));
        }
        (false, None) => {
            let interval = config().device_polling_interval;
            let too_soon = code
                .last_polled_at
                .is_some_and(|polled| current.duration_since(polled) < interval);
            update!(DeviceCode::query().filter(DeviceCode::id.eq(&code.id)) { last_polled_at: Some(current) }).await?;
            if too_soon {
                return Ok(Err(OAuthError::new("slow_down", "The device is polling too often.")));
            }
            return Ok(Err(OAuthError::new(
                "authorization_pending",
                "The user hasn't approved the device yet.",
            )));
        }
        (false, Some(_)) => {}
    }

    // Spending the code and checking that it was unspent is one statement, so two polls racing
    // can't both win.
    let spent = update!(DeviceCode::query().filter(DeviceCode::id.eq(&code.id) & DeviceCode::revoked.eq(false)) {
        revoked: true,
    })
    .await?;
    if spent == 0 {
        return Ok(Err(OAuthError::invalid_grant("The device code has already been used.")));
    }
    let grant = Grant {
        refresh: client.has_grant_type("refresh_token"),
        ..Grant::new(client, code.user_id, code.scopes.0)
    };
    Ok(Ok(issue(keys, grant).await?))
}

/// `GET /oauth/device`: the page where the user types in the code their device shows.
pub async fn show(request: Request) -> laravel::Result<Response> {
    let user_code = query_user_code(&request);
    Ok(device_page(props! { "userCode" => user_code }))
}

/// `GET /oauth/device/authorize?user_code=...`: the consent screen for the device whose code the
/// user typed in.
pub async fn show_authorization<U: OAuthUser>(user: Authenticated<U>, request: Request) -> laravel::Result<Response> {
    let typed = query_user_code(&request);
    let Some(code) = pending_device_code(&normalize_user_code(&typed)).await? else {
        return Ok(invalid_code(
            &typed,
            "That code isn't valid, or it has expired. Check your device for a new one.",
        ));
    };
    let Some(client) = Client::find_active(&code.client_id.to_string()).await? else {
        return Ok(invalid_code(&typed, "That device's application is no longer active."));
    };
    if !user.may_connect(&client) {
        return Err(laravel::abort_with(403, "You can't connect this application."));
    }

    let pending = Pending {
        token: laravel::str::random(40),
        user_id: user.auth_id(),
        client_id: client.id.to_string(),
        scopes: code.scopes.0.clone(),
        device_code_id: Some(code.id.clone()),
        created_at: now().as_second(),
        ..Pending::default()
    };
    remember(&request, pending.clone())?;
    consent_screen(
        &request,
        &client,
        &pending,
        props! {
            "device" => true,
            "userCode" => format_user_code(&code.user_code),
            "approveUrl" => laravel::url::to("/oauth/device/authorize"),
            "denyUrl" => laravel::url::to("/oauth/device/authorize/deny"),
        },
    )
}

/// `POST /oauth/device/authorize`: the user approves the device, which gets its tokens when it
/// next polls.
pub async fn approve<U: OAuthUser>(user: Authenticated<U>, request: Request) -> laravel::Result<Response> {
    let decision: Decision = request.parse()?;
    let token = decision.auth_token.as_deref().unwrap_or_default();
    let Some(pending) = take(&request, token, user.auth_id(), true)? else {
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

    let current = now();
    let approved = update!(DeviceCode::query().filter(
        DeviceCode::id.eq(pending.device_code_id.unwrap_or_default())
            & DeviceCode::revoked.eq(false)
            & DeviceCode::user_approved_at.is_null()
            & DeviceCode::expires_at.gt(current)
    ) {
        user_id: Some(pending.user_id),
        user_approved_at: Some(current),
        scopes: JsonText(scopes),
    })
    .await?;
    if approved == 0 {
        return expired();
    }
    Ok(device_page(props! { "status" => "approved" }))
}

/// `POST /oauth/device/authorize/deny` and `DELETE /oauth/device/authorize`: the user denies the
/// device.
pub async fn deny<U: OAuthUser>(user: Authenticated<U>, request: Request) -> laravel::Result<Response> {
    let decision: Decision = request.parse()?;
    let token = decision.auth_token.as_deref().unwrap_or_default();
    let Some(pending) = take(&request, token, user.auth_id(), true)? else {
        return expired();
    };
    update!(DeviceCode::query().filter(
        DeviceCode::id.eq(pending.device_code_id.unwrap_or_default()) & DeviceCode::user_approved_at.is_null()
    ) {
        revoked: true,
    })
    .await?;
    Ok(device_page(props! { "status" => "denied" }))
}

/// The `oauth/device` page, with `extra` added to the props it always has: `userCode`, the code
/// typed in so far; `status`, `approved` or `denied` once the user has answered; `error`, why a
/// code wasn't accepted; and `authorizeUrl`, where its form sends `user_code`.
fn device_page(extra: inertia::Props) -> Response {
    let mut props = props! {
        "userCode" => "",
        "status" => Value::Null,
        "error" => Value::Null,
        "authorizeUrl" => laravel::url::to("/oauth/device/authorize"),
    };
    for (key, value) in extra {
        props.insert(key, value);
    }
    Response::new(inertia::render("oauth/device", props))
}

fn invalid_code(typed: &str, error: &str) -> Response {
    device_page(props! { "userCode" => typed.to_owned(), "error" => error.to_owned() }).with_status(422)
}

fn query_user_code(request: &Request) -> String {
    url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
        .find(|(name, _)| name == "user_code")
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

/// The device code a user may still approve.
async fn pending_device_code(user_code: &str) -> laravel::Result<Option<DeviceCode>> {
    if user_code.len() != USER_CODE_LENGTH {
        return Ok(None);
    }
    DeviceCode::query()
        .filter(
            DeviceCode::user_code.eq(user_code)
                & DeviceCode::revoked.eq(false)
                & DeviceCode::user_approved_at.is_null()
                & DeviceCode::expires_at.is_future(),
        )
        .first()
        .await
}

/// Eight random letters from [`USER_CODE_ALPHABET`], about 34 bits: enough, since the code entry
/// page is throttled and codes expire.
fn new_user_code() -> String {
    let mut code = String::with_capacity(USER_CODE_LENGTH);
    while code.len() < USER_CODE_LENGTH {
        // Each character of `random` is equally likely, so keeping only the alphabet's letters
        // leaves each of those equally likely too.
        code.extend(
            laravel::str::random(64)
                .chars()
                .filter(|c| USER_CODE_ALPHABET.contains(*c))
                .take(USER_CODE_LENGTH - code.len()),
        );
    }
    code
}

/// A user code as two halves, such as `BDFG-HJKL`.
fn format_user_code(code: &str) -> String {
    if code.len() != USER_CODE_LENGTH {
        return code.to_owned();
    }
    format!("{}-{}", &code[..4], &code[4..])
}

/// A typed user code, ignoring case, spaces and dashes.
fn normalize_user_code(typed: &str) -> String {
    typed
        .chars()
        .map(|c| c.to_ascii_uppercase())
        .filter(|c| USER_CODE_ALPHABET.contains(*c))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes_are_eight_letters_from_the_alphabet() {
        let code = new_user_code();
        assert_eq!(code.len(), 8);
        assert!(code.chars().all(|c| USER_CODE_ALPHABET.contains(c)));
    }

    #[test]
    fn typed_codes_ignore_case_spaces_and_dashes() {
        assert_eq!(normalize_user_code(" bdfg-hjkl "), "BDFGHJKL");
        assert_eq!(format_user_code("BDFGHJKL"), "BDFG-HJKL");
    }
}
