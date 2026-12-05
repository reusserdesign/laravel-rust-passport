mod support;

use laravel::model::update;
use laravel::testing::prelude::*;
use passport::PassportConfig;
use support::*;

fn password_app() -> Application {
    app_with(|config| config.section_mut::<PassportConfig>().password_grant = true)
}

/// Taylor, with the password `secret`, and a password client's ID and secret.
async fn setup(app: &Application) -> (User, String, String) {
    let mut taylor = taylor(app).await;
    let new = app
        .scope(async || {
            let hash = laravel::hash::make("secret").await?;
            update!(taylor { password: Some(hash) }).await?;
            passport::clients::create_password_client("CLI", true).await
        })
        .await
        .unwrap();
    (taylor, new.client.id.to_string(), new.plain_secret.unwrap())
}

async fn log_in(
    app: &Application,
    client_id: &str,
    secret: &str,
    username: &str,
    password: &str,
) -> laravel::testing::TestResponse {
    app.post("/oauth/token")
        .form(json!({
            "grant_type": "password",
            "client_id": client_id,
            "client_secret": secret,
            "username": username,
            "password": password,
            "scope": "mcp:read",
        }))
        .await
}

#[tokio::test]
async fn the_password_grant_is_off_unless_enabled() {
    let app = app();
    let (_, client_id, secret) = setup(&app).await;

    log_in(&app, &client_id, &secret, "taylor@example.com", "secret")
        .await
        .assert_status(400)
        .assert_json_path("error", "unsupported_grant_type");
}

#[tokio::test]
async fn a_users_password_gets_tokens() {
    let app = password_app();
    let (_, client_id, secret) = setup(&app).await;

    let tokens = log_in(&app, &client_id, &secret, "Taylor@Example.com", "secret").await;
    tokens
        .assert_ok()
        .assert_json_path("scope", "mcp:read")
        .assert_json_path("token_type", "Bearer");
    let tokens = tokens.json();
    assert!(tokens["refresh_token"].is_string());

    api(&app, "/api/me", &tokens["access_token"])
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");
}

#[tokio::test]
async fn wrong_passwords_fail_and_are_throttled() {
    let app = password_app();
    let (_, client_id, secret) = setup(&app).await;

    for _ in 0..5 {
        log_in(&app, &client_id, &secret, "taylor@example.com", "wrong")
            .await
            .assert_status(400)
            .assert_json_path("error", "invalid_grant");
    }
    log_in(&app, &client_id, &secret, "taylor@example.com", "secret")
        .await
        .assert_status(429);
}

#[tokio::test]
async fn unknown_users_fail_like_wrong_passwords() {
    let app = password_app();
    let (_, client_id, secret) = setup(&app).await;

    log_in(&app, &client_id, &secret, "nobody@example.com", "secret")
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant");
}

#[tokio::test]
async fn only_password_clients_may_use_the_grant() {
    let app = password_app();
    setup(&app).await;
    let (client_id, secret) = client_credentials(&app, "Reports").await;

    log_in(&app, &client_id, &secret, "taylor@example.com", "secret")
        .await
        .assert_status(400)
        .assert_json_path("error", "unauthorized_client");
}

#[tokio::test]
async fn users_who_may_not_connect_are_refused() {
    let app = password_app();
    let (mut taylor, client_id, secret) = setup(&app).await;
    app.scope(async || {
        update!(taylor {
            email: "blocked@example.com"
        })
        .await
    })
    .await
    .unwrap();

    log_in(&app, &client_id, &secret, "blocked@example.com", "secret")
        .await
        .assert_json_path("error", "invalid_grant");
}

#[tokio::test]
async fn discovery_lists_the_grant_when_it_is_on() {
    let app = password_app();

    let metadata = app.get("/.well-known/oauth-authorization-server").await.json();
    assert!(
        metadata["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("password"))
    );
}
