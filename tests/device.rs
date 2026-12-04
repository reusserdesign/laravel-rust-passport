mod support;

use laravel::model::update;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use passport::Client;
use passport::models::DeviceCode;
use support::*;

/// Make a public device client, returning its ID.
async fn device_client(app: &Application) -> String {
    app.command_args(["passport:client", "--name", "TV", "--device", "--public"])
        .await
        .assert_successful();
    let client = app
        .scope(async || Client::query().filter(Client::name.eq("TV")).first().await)
        .await
        .unwrap()
        .unwrap();
    client.id.to_string()
}

async fn start(app: &Application, client_id: &str, scope: &str) -> Value {
    let response = app
        .post("/oauth/device/code")
        .form(json!({ "client_id": client_id, "scope": scope }))
        .await;
    response.assert_ok().assert_header("cache-control", "no-store");
    response.json()
}

async fn poll(app: &Application, client_id: &str, device_code: &Value) -> TestResponse {
    app.post("/oauth/token")
        .form(json!({
            "grant_type": passport::DEVICE_CODE,
            "client_id": client_id,
            "device_code": device_code,
        }))
        .await
}

/// Open the device's consent screen as `user`, returning it and its `authToken`.
async fn device_consent(app: &Application, user: &User, user_code: &str) -> (TestResponse, String) {
    let response = app
        .get(format!("/oauth/device/authorize?user_code={}", encode(user_code)))
        .header("x-inertia", "true")
        .acting_as(user)
        .await;
    response.assert_ok();
    let token = response.json()["props"]["authToken"].as_str().unwrap().to_owned();
    (response, token)
}

/// Let the device poll again without slowing down.
async fn wait_out_the_interval(app: &Application) {
    app.scope(async || update!(DeviceCode::query() { last_polled_at: None::<laravel::time::Timestamp> }).await)
        .await
        .unwrap();
}

#[tokio::test]
async fn discovery_names_the_device_endpoint() {
    let app = app();

    app.get("/.well-known/oauth-authorization-server")
        .await
        .assert_ok()
        .assert_json_path("device_authorization_endpoint", "http://localhost/oauth/device/code")
        .assert_json_path("grant_types_supported.3", passport::DEVICE_CODE);
}

#[tokio::test]
async fn a_device_gets_tokens_once_its_user_approves() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = device_client(&app).await;

    let started = start(&app, &client_id, "mcp:use").await;
    let user_code = started["user_code"].as_str().unwrap().to_owned();
    assert_eq!(user_code.len(), 9, "two halves of four letters");
    assert_eq!(started["verification_uri"], "http://localhost/oauth/device");
    assert_eq!(started["interval"], 5);

    poll(&app, &client_id, &started["device_code"])
        .await
        .assert_status(400)
        .assert_json_path("error", "authorization_pending");
    poll(&app, &client_id, &started["device_code"])
        .await
        .assert_status(400)
        .assert_json_path("error", "slow_down");

    app.get(format!("/oauth/device?user_code={user_code}"))
        .header("x-inertia", "true")
        .acting_as(&taylor)
        .await
        .assert_ok()
        .assert_inertia()
        .component("oauth/device")
        .equals("userCode", json!(user_code))
        .equals("authorizeUrl", json!("http://localhost/oauth/device/authorize"));

    // Typed in lower case, without the dash.
    let (screen, auth_token) = device_consent(&app, &taylor, &user_code.to_lowercase().replace('-', "")).await;
    screen
        .assert_inertia()
        .component("oauth/authorize")
        .equals("device", json!(true))
        .equals("userCode", json!(user_code))
        .equals("client.name", json!("TV"))
        .equals("approveUrl", json!("http://localhost/oauth/device/authorize"));

    app.post("/oauth/device/authorize")
        .header("x-inertia", "true")
        .acting_as(&taylor)
        .with_cookies_from(&screen)
        .form(json!({ "auth_token": auth_token, "scope": "mcp:read" }))
        .await
        .assert_ok()
        .assert_inertia()
        .component("oauth/device")
        .equals("status", json!("approved"));

    wait_out_the_interval(&app).await;
    let tokens = poll(&app, &client_id, &started["device_code"]).await;
    tokens.assert_ok().assert_json_path("scope", "mcp:read");
    assert!(tokens.json()["refresh_token"].is_string());

    api(&app, "/api/me", &tokens.json()["access_token"])
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");

    poll(&app, &client_id, &started["device_code"])
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
}

#[tokio::test]
async fn a_denied_device_hears_so() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = device_client(&app).await;
    let started = start(&app, &client_id, "mcp:use").await;

    let (screen, auth_token) = device_consent(&app, &taylor, started["user_code"].as_str().unwrap()).await;
    app.post("/oauth/device/authorize/deny")
        .header("x-inertia", "true")
        .acting_as(&taylor)
        .with_cookies_from(&screen)
        .form(json!({ "auth_token": auth_token }))
        .await
        .assert_ok()
        .assert_inertia()
        .equals("status", json!("denied"));

    poll(&app, &client_id, &started["device_code"])
        .await
        .assert_status(400)
        .assert_json_path("error", "access_denied");
}

#[tokio::test]
async fn unknown_and_expired_codes_are_refused() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = device_client(&app).await;
    let started = start(&app, &client_id, "mcp:use").await;

    app.get("/oauth/device/authorize?user_code=BBBB-BBBB")
        .header("x-inertia", "true")
        .acting_as(&taylor)
        .await
        .assert_status(422)
        .assert_inertia()
        .component("oauth/device")
        .has("error");

    app.scope(async || {
        let past = laravel::now().timestamp() - laravel::time::SignedDuration::from_mins(1);
        update!(DeviceCode::query() { expires_at: past }).await
    })
    .await
    .unwrap();

    app.get(format!(
        "/oauth/device/authorize?user_code={}",
        started["user_code"].as_str().unwrap()
    ))
    .header("x-inertia", "true")
    .acting_as(&taylor)
    .await
    .assert_status(422);
    poll(&app, &client_id, &started["device_code"])
        .await
        .assert_status(400)
        .assert_json_path("error", "expired_token");
}

#[tokio::test]
async fn only_device_clients_start_the_device_flow() {
    let app = app();
    taylor(&app).await;
    let registered = register(&app).await;

    app.post("/oauth/device/code")
        .form(json!({ "client_id": registered, "scope": "mcp:use" }))
        .await
        .assert_status(400)
        .assert_json_path("error", "unauthorized_client");

    let client_id = device_client(&app).await;
    app.post("/oauth/device/code")
        .form(json!({ "client_id": client_id, "scope": "nonsense" }))
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_scope");
}

#[tokio::test]
async fn a_device_consent_screen_cant_approve_a_redirect() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = device_client(&app).await;
    let started = start(&app, &client_id, "mcp:use").await;
    let (screen, auth_token) = device_consent(&app, &taylor, started["user_code"].as_str().unwrap()).await;

    app.post("/oauth/authorize")
        .header("x-inertia", "true")
        .acting_as(&taylor)
        .with_cookies_from(&screen)
        .form(json!({ "auth_token": auth_token }))
        .await
        .assert_status(409);
}
