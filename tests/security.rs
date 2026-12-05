mod support;

use laravel::model::update;
use laravel::testing::prelude::*;
use support::*;

#[tokio::test]
async fn a_blocked_or_deleted_users_token_stops_working_everywhere() {
    let app = app();
    let taylor = taylor(&app).await;
    let (_, tokens) = connect(&app, &taylor, "mcp:use").await;
    let token = &tokens["access_token"];
    api(&app, "/api/write", token).await.assert_ok();
    api(&app, "/mcp/tools/show-orders", token).await.assert_ok();

    app.scope(async || update!(User::query().filter(User::id.eq(taylor.id)) { email: "blocked@example.com" }).await)
        .await
        .unwrap();
    api(&app, "/api/write", token).await.assert_status(401);
    api(&app, "/api/token", token).await.assert_status(401);

    app.scope(async || User::query().filter(User::id.eq(taylor.id)).delete().await)
        .await
        .unwrap();
    api(&app, "/api/write", token).await.assert_status(401);
}

#[tokio::test]
async fn a_verifier_for_a_code_without_a_challenge_is_refused() {
    let app = app();
    let taylor = taylor(&app).await;
    let output = app
        .command_args(["passport:client", "--name", "Dashboard", "--redirect-uri", REDIRECT_URI])
        .await;
    output.assert_successful();
    let stderr = output.error_output();
    let secret = stderr
        .lines()
        .skip_while(|line| !line.contains("Client secret"))
        .nth(1)
        .unwrap()
        .trim()
        .to_owned();
    let client = app
        .scope(async || passport::Client::query().first().await)
        .await
        .unwrap()
        .unwrap();
    let url = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=mcp:read",
        client.id,
        encode(REDIRECT_URI)
    );
    let (screen, auth_token) = consent(&app, &taylor, &url).await;
    let code = redirect_param(
        &approve(&app, &taylor, &screen, json!({ "auth_token": auth_token })).await,
        "code",
    )
    .unwrap();

    app.post("/oauth/token")
        .form(json!({
            "grant_type": "authorization_code",
            "client_id": client.id.to_string(),
            "client_secret": secret,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": VERIFIER,
        }))
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_grant")
        .assert_json_path(
            "error_description",
            "The authorization request had no PKCE code challenge.",
        );
}
