mod support;

use laravel::testing::prelude::*;
use support::*;

#[tokio::test]
async fn tests_act_as_a_user_with_scopes() {
    let app = app();
    let taylor = taylor(&app).await;

    let token = passport::testing::acting_as(&app, &taylor, ["mcp:read"]).await;
    app.get("/api/me")
        .header("accept", "application/json")
        .token(&token)
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");
    app.get("/api/write")
        .header("accept", "application/json")
        .token(&token)
        .await
        .assert_status(403);
    app.get("/api/client")
        .header("accept", "application/json")
        .token(&token)
        .await
        .assert_status(401);
}

#[tokio::test]
async fn tests_act_as_a_client_for_itself() {
    let app = app();
    app.command("migrate").await.assert_successful();

    let token = passport::testing::acting_as_client(&app, None, ["mcp:read"]).await;
    app.get("/api/client")
        .header("accept", "application/json")
        .token(&token)
        .await
        .assert_ok()
        .assert_json_path("user_id", Value::Null);

    // The test client gets no tokens from any endpoint.
    let client = app
        .scope(async || passport::Client::query().first().await)
        .await
        .unwrap()
        .unwrap();
    app.post("/oauth/token")
        .form(json!({ "grant_type": "client_credentials", "client_id": client.id.to_string() }))
        .await
        .assert_status(400)
        .assert_json_path("error", "unauthorized_client");
}

#[tokio::test]
async fn issued_tokens_take_only_registered_scopes() {
    let app = app();
    app.command("migrate").await.assert_successful();
    app.command("passport:client --personal").await.assert_successful();
    let client = app
        .scope(async || passport::personal_access_client().await)
        .await
        .unwrap()
        .unwrap();

    for scope in ["nonsense", passport::ALL_SCOPES] {
        let issued = app
            .scope(async || passport::issue_token(&client, None, [scope]).await)
            .await;
        assert!(issued.is_err(), "{scope} isn't a registered scope");
    }
}
