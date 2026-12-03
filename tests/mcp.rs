mod support;

use laravel::testing::prelude::*;
use support::*;

const RESOURCE: &str = "http://localhost/mcp/app";

async fn connect_to(app: &Application, user: &User, resource: &str) -> (String, Value) {
    let client_id = register(app).await;
    let url = format!("{}&resource={}", authorize_url(&client_id, "mcp:use"), encode(resource));
    let (screen, auth_token) = consent(app, user, &url).await;
    let code = redirect_param(
        &approve(app, user, &screen, json!({ "auth_token": auth_token })).await,
        "code",
    )
    .unwrap();
    let tokens = exchange(app, &client_id, &code).await;
    tokens.assert_ok();
    (client_id, tokens.json())
}

#[tokio::test]
async fn a_token_for_one_mcp_server_works_only_there() {
    let app = app();
    let taylor = taylor(&app).await;
    let (_, tokens) = connect_to(&app, &taylor, RESOURCE).await;

    api(&app, "/mcp/app", &tokens["access_token"]).await.assert_ok();
    api(&app, "/mcp/other", &tokens["access_token"])
        .await
        .assert_status(401);
    api(&app, "/api/me", &tokens["access_token"]).await.assert_status(401);
}

#[tokio::test]
async fn refreshed_tokens_stay_bound_to_their_resource() {
    let app = app();
    let taylor = taylor(&app).await;
    let (client_id, tokens) = connect_to(&app, &taylor, RESOURCE).await;

    app.post("/oauth/token")
        .form(json!({
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": tokens["refresh_token"],
            "resource": "http://localhost/mcp/other",
        }))
        .await
        .assert_status(400)
        .assert_json_path("error", "invalid_target");

    let refreshed = refresh(&app, &client_id, tokens["refresh_token"].as_str().unwrap())
        .await
        .json();
    api(&app, "/mcp/app", &refreshed["access_token"]).await.assert_ok();
    api(&app, "/mcp/other", &refreshed["access_token"])
        .await
        .assert_status(401);
}

#[tokio::test]
async fn resources_on_other_sites_are_refused() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let url = format!(
        "{}&resource={}",
        authorize_url(&client_id, "mcp:use"),
        encode("https://elsewhere.example/mcp")
    );

    let response = app.get(&url).acting_as(&taylor).await;
    assert_eq!(redirect_param(&response, "error").as_deref(), Some("invalid_target"));
}

#[tokio::test]
async fn read_only_grants_call_read_only_tools_only() {
    let app = app();
    let taylor = taylor(&app).await;
    let (_, tokens) = connect(&app, &taylor, "mcp:read").await;

    api(&app, "/mcp/tools/show-report", &tokens["access_token"])
        .await
        .assert_ok();
    api(&app, "/mcp/tools/update-report", &tokens["access_token"])
        .await
        .assert_status(403)
        .assert_see("mcp:write");

    let (_, full) = connect(&app, &taylor, "mcp:use").await;
    api(&app, "/mcp/tools/update-report", &full["access_token"])
        .await
        .assert_ok();
}
