mod support;

use laravel::testing::prelude::*;
use support::*;

#[tokio::test]
async fn discovery_names_every_endpoint() {
    let app = app();

    app.get("/.well-known/oauth-authorization-server")
        .await
        .assert_ok()
        .assert_json_path("issuer", "http://localhost")
        .assert_json_path("authorization_endpoint", "http://localhost/oauth/authorize")
        .assert_json_path("token_endpoint", "http://localhost/oauth/token")
        .assert_json_path("registration_endpoint", "http://localhost/oauth/register")
        .assert_json_path("code_challenge_methods_supported", json!(["S256"]))
        .assert_json_path("scopes_supported", json!(["mcp:use", "mcp:read", "mcp:write"]));

    app.get("/.well-known/oauth-authorization-server/mcp/weather")
        .await
        .assert_ok()
        .assert_json_path("token_endpoint", "http://localhost/oauth/token");

    app.get("/.well-known/jwks.json")
        .await
        .assert_ok()
        .assert_json_path("keys.0.kty", "RSA")
        .assert_json_path("keys.0.alg", "RS256");
}

#[tokio::test]
async fn a_user_connects_a_client_and_its_token_reaches_the_api() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;

    let (screen, auth_token) = consent(&app, &taylor, &authorize_url(&client_id, "mcp:use")).await;
    screen
        .assert_inertia()
        .component("oauth/authorize")
        .equals("client.name", json!("Claude"))
        .equals("client.redirectHost", json!("claude.ai"))
        .equals("scopes.0.id", json!("mcp:use"));

    let approved = approve(&app, &taylor, &screen, json!({ "auth_token": auth_token })).await;
    approved.assert_redirect();
    assert!(approved.header("location").unwrap().starts_with(REDIRECT_URI));
    assert_eq!(redirect_param(&approved, "state").as_deref(), Some("xyz"));
    let code = redirect_param(&approved, "code").unwrap();

    let tokens = exchange(&app, &client_id, &code).await;
    tokens
        .assert_ok()
        .assert_header("cache-control", "no-store")
        .assert_json_path("token_type", "Bearer")
        .assert_json_path("scope", "mcp:use");
    let access_token = tokens.json()["access_token"].as_str().unwrap().to_owned();

    app.get("/api/me")
        .header("accept", "application/json")
        .token(&access_token)
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");
    app.get("/api/write")
        .header("accept", "application/json")
        .token(&access_token)
        .await
        .assert_ok()
        .assert_json_path("can_write", true);
}

#[tokio::test]
async fn a_code_works_once_and_reusing_it_ends_the_grant() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &authorize_url(&client_id, "mcp:use")).await;
    let approved = approve(&app, &taylor, &screen, json!({ "auth_token": auth_token })).await;
    let code = redirect_param(&approved, "code").unwrap();

    let tokens = exchange(&app, &client_id, &code).await.json();
    exchange(&app, &client_id, &code)
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");

    app.get("/api/me")
        .header("accept", "application/json")
        .token(tokens["access_token"].as_str().unwrap())
        .await
        .assert_status(401);
}

#[tokio::test]
async fn the_code_verifier_must_match_the_challenge() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &authorize_url(&client_id, "mcp:use")).await;
    let code = redirect_param(
        &approve(&app, &taylor, &screen, json!({ "auth_token": auth_token })).await,
        "code",
    )
    .unwrap();

    app.post("/oauth/token")
        .form(json!({
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": "x".repeat(43),
        }))
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
}

#[tokio::test]
async fn public_clients_must_use_pkce() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let url = format!(
        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={}&state=xyz",
        encode(REDIRECT_URI)
    );

    let response = app.get(&url).acting_as(&taylor).await;
    response.assert_redirect();
    assert_eq!(redirect_param(&response, "error").as_deref(), Some("invalid_request"));
    assert_eq!(redirect_param(&response, "state").as_deref(), Some("xyz"));
}

#[tokio::test]
async fn an_unregistered_redirect_uri_gets_an_error_page_not_a_redirect() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let url = authorize_url(&client_id, "mcp:use").replace(&encode(REDIRECT_URI), &encode("https://evil.example/cb"));

    app.get(&url)
        .acting_as(&taylor)
        .await
        .assert_status(400)
        .assert_header_missing("location");
}

#[tokio::test]
async fn unknown_scopes_go_back_to_the_client() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;

    let response = app.get(authorize_url(&client_id, "admin")).acting_as(&taylor).await;
    assert_eq!(redirect_param(&response, "error").as_deref(), Some("invalid_scope"));
}

#[tokio::test]
async fn guests_go_to_the_login_page_first() {
    let app = app();
    taylor(&app).await;
    let client_id = register(&app).await;

    app.get(authorize_url(&client_id, "mcp:use"))
        .await
        .assert_redirect_to("http://localhost/login");

    let response = app
        .get(format!("{}&prompt=none", authorize_url(&client_id, "mcp:use")))
        .await;
    assert_eq!(redirect_param(&response, "error").as_deref(), Some("login_required"));
}

#[tokio::test]
async fn denying_tells_the_client() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &authorize_url(&client_id, "mcp:use")).await;

    let response = app
        .post("/oauth/authorize/deny")
        .acting_as(&taylor)
        .with_cookies_from(&screen)
        .form(json!({ "auth_token": auth_token }))
        .await;
    assert_eq!(redirect_param(&response, "error").as_deref(), Some("access_denied"));
    assert_eq!(redirect_param(&response, "state").as_deref(), Some("xyz"));
}

#[tokio::test]
async fn two_open_consent_screens_both_work() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let url = authorize_url(&client_id, "mcp:use");
    let (first, first_token) = consent(&app, &taylor, &url).await;
    let second = app
        .get(&url)
        .header("x-inertia", "true")
        .acting_as(&taylor)
        .with_cookies_from(&first)
        .await;
    let second_token = second.json()["props"]["authToken"].as_str().unwrap().to_owned();

    approve(&app, &taylor, &second, json!({ "auth_token": first_token }))
        .await
        .assert_redirect();
    approve(&app, &taylor, &second, json!({ "auth_token": second_token }))
        .await
        .assert_redirect();
}

#[tokio::test]
async fn a_stale_consent_screen_gets_the_expired_page() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &authorize_url(&client_id, "mcp:use")).await;
    approve(&app, &taylor, &screen, json!({ "auth_token": auth_token })).await;

    app.post("/oauth/authorize")
        .header("x-inertia", "true")
        .acting_as(&taylor)
        .with_cookies_from(&screen)
        .form(json!({ "auth_token": auth_token }))
        .await
        .assert_status(409)
        .assert_inertia()
        .component("oauth/authorize-expired");
}

#[tokio::test]
async fn users_can_approve_read_only_access() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &authorize_url(&client_id, "mcp:use")).await;
    screen.assert_inertia().has("includedScopes");

    let approved = approve(
        &app,
        &taylor,
        &screen,
        json!({ "auth_token": auth_token, "scope": "mcp:read" }),
    )
    .await;
    let tokens = exchange(&app, &client_id, &redirect_param(&approved, "code").unwrap()).await;
    tokens.assert_json_path("scope", "mcp:read");
    let access_token = tokens.json()["access_token"].as_str().unwrap().to_owned();

    app.get("/api/token")
        .header("accept", "application/json")
        .token(&access_token)
        .await
        .assert_ok()
        .assert_json_path("can_write", false);
    app.get("/api/write")
        .header("accept", "application/json")
        .token(&access_token)
        .await
        .assert_status(403)
        .assert_header_contains("www-authenticate", "insufficient_scope");
}

#[tokio::test]
async fn approving_can_only_narrow_the_scopes() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &authorize_url(&client_id, "mcp:read")).await;

    approve(
        &app,
        &taylor,
        &screen,
        json!({ "auth_token": auth_token, "scope": "mcp:write" }),
    )
    .await
    .assert_status(400);
}

#[tokio::test]
async fn tokens_stop_working_when_their_user_may_no_longer_connect() {
    let app = app();
    let taylor = taylor(&app).await;
    let (_, tokens) = connect(&app, &taylor, "mcp:use").await;
    let access_token = tokens["access_token"].as_str().unwrap();

    app.scope(async || {
        let mut user = taylor.clone();
        laravel::model::update!(user {
            email: "blocked@example.com"
        })
        .await
    })
    .await
    .unwrap();

    app.get("/api/me")
        .header("accept", "application/json")
        .token(access_token)
        .await
        .assert_status(401);
}

#[tokio::test]
async fn users_who_may_not_connect_are_refused() {
    let app = app();
    let blocked = with_user(&app, "blocked@example.com").await;
    let client_id = register(&app).await;

    app.get(authorize_url(&client_id, "mcp:use"))
        .acting_as(&blocked)
        .await
        .assert_status(403);
}

#[tokio::test]
async fn refresh_tokens_rotate_and_a_reused_one_ends_the_grant() {
    let app = app();
    let taylor = taylor(&app).await;
    let (client_id, tokens) = connect(&app, &taylor, "mcp:use").await;
    let first_refresh = tokens["refresh_token"].as_str().unwrap();

    let refreshed = refresh(&app, &client_id, first_refresh).await;
    refreshed.assert_ok().assert_json_path("scope", "mcp:use");
    let refreshed = refreshed.json();
    let access_token = refreshed["access_token"].as_str().unwrap();

    app.get("/api/me")
        .header("accept", "application/json")
        .token(tokens["access_token"].as_str().unwrap())
        .await
        .assert_status(401);
    app.get("/api/me")
        .header("accept", "application/json")
        .token(access_token)
        .await
        .assert_ok();

    refresh(&app, &client_id, first_refresh)
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
    app.get("/api/me")
        .header("accept", "application/json")
        .token(access_token)
        .await
        .assert_status(401);
    refresh(&app, &client_id, refreshed["refresh_token"].as_str().unwrap())
        .await
        .assert_status(400);
}

#[tokio::test]
async fn a_refresh_can_narrow_the_scopes_but_not_widen_them() {
    let app = app();
    let taylor = taylor(&app).await;
    let (client_id, tokens) = connect(&app, &taylor, "mcp:read").await;

    app.post("/oauth/token")
        .form(json!({
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": tokens["refresh_token"],
            "scope": "mcp:write",
        }))
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_scope");
}

#[tokio::test]
async fn another_client_cant_use_the_code() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let other = register(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &authorize_url(&client_id, "mcp:use")).await;
    let code = redirect_param(
        &approve(&app, &taylor, &screen, json!({ "auth_token": auth_token })).await,
        "code",
    )
    .unwrap();

    exchange(&app, &other, &code)
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
}

#[tokio::test]
async fn unknown_clients_fail_to_authenticate() {
    let app = app();
    taylor(&app).await;

    app.post("/oauth/token")
        .form(json!({ "grant_type": "authorization_code", "client_id": "nope", "code": "x" }))
        .await
        .assert_status(401)
        .assert_json_path("error", "invalid_client");
}

#[tokio::test]
async fn revoked_tokens_stop_working() {
    let app = app();
    let taylor = taylor(&app).await;
    let (client_id, tokens) = connect(&app, &taylor, "mcp:use").await;
    let access_token = tokens["access_token"].as_str().unwrap();

    app.post("/oauth/revoke")
        .form(json!({ "client_id": client_id, "token": access_token }))
        .await
        .assert_ok();

    app.get("/api/me")
        .header("accept", "application/json")
        .token(access_token)
        .await
        .assert_status(401);
    refresh(&app, &client_id, tokens["refresh_token"].as_str().unwrap())
        .await
        .assert_status(400);
}

#[tokio::test]
async fn tokens_from_another_server_are_refused() {
    let app = app();
    taylor(&app).await;
    let header = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9";
    let claims = "eyJzdWIiOiIxIiwiZXhwIjo5OTk5OTk5OTk5fQ";

    app.get("/api/me")
        .header("accept", "application/json")
        .token(format!("{header}.{claims}.c2lnbmF0dXJl"))
        .await
        .assert_status(401);
    app.get("/api/token")
        .header("accept", "application/json")
        .token("not-a-jwt")
        .await
        .assert_status(401);
}

#[tokio::test]
async fn users_see_and_disconnect_their_connected_apps() {
    let app = app();
    let taylor = taylor(&app).await;
    let (client_id, tokens) = connect(&app, &taylor, "mcp:use").await;

    app.get("/oauth/connections")
        .acting_as(&taylor)
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.name", "Claude")
        .assert_json_path("0.scopes", json!(["mcp:use"]));

    app.delete(format!("/oauth/connections/{client_id}"))
        .acting_as(&taylor)
        .await
        .assert_redirect();

    app.get("/api/me")
        .header("accept", "application/json")
        .token(tokens["access_token"].as_str().unwrap())
        .await
        .assert_status(401);
    app.get("/oauth/connections")
        .acting_as(&taylor)
        .await
        .assert_json_count(0);
}

#[tokio::test]
async fn prompt_login_signs_the_user_in_again() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let url = format!("{}&prompt=login", authorize_url(&client_id, "mcp:use"));
    let signed_in = app.post(format!("/test/login/{}", taylor.id)).await;
    signed_in.assert_ok();

    let prompted = app.get(&url).with_cookies_from(&signed_in).await;
    prompted.assert_redirect_to("http://localhost/login").assert_guest();

    let again = app
        .post(format!("/test/login/{}", taylor.id))
        .with_cookies_from(&prompted)
        .await;
    app.get(&url)
        .header("x-inertia", "true")
        .with_cookies_from(&again)
        .await
        .assert_ok()
        .assert_inertia()
        .component("oauth/authorize");
}

#[tokio::test]
async fn codes_and_refresh_tokens_are_laravel_passports_encrypted_payloads() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &authorize_url(&client_id, "mcp:use")).await;
    let approved = approve(&app, &taylor, &screen, json!({ "auth_token": auth_token })).await;
    let code = redirect_param(&approved, "code").unwrap();
    // defuse/php-encryption's version 2 header, as league/oauth2-server encrypts them.
    assert!(code.starts_with("def50200"));

    let tokens = exchange(&app, &client_id, &code).await.json();
    assert!(tokens["refresh_token"].as_str().unwrap().starts_with("def50200"));

    // A code or refresh token that doesn't decrypt is refused.
    refresh(
        &app,
        &client_id,
        &format!("{}00", tokens["refresh_token"].as_str().unwrap()),
    )
    .await
    .assert_status(400)
    .assert_json_path("error", "invalid_grant");
}
