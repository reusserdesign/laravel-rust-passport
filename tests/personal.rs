mod support;

use laravel::testing::prelude::*;
use support::*;

async fn personal_client(app: &Application) {
    app.command("passport:client --personal").await.assert_successful();
}

#[tokio::test]
async fn a_personal_access_token_reaches_the_api_and_lasts_a_year() {
    let app = app();
    let taylor = taylor(&app).await;
    personal_client(&app).await;

    let token = app
        .scope(async || passport::create_token(taylor.id, "Deploy script", ["mcp:read"]).await)
        .await
        .unwrap();
    assert_eq!(token.token.name.as_deref(), Some("Deploy script"));
    let days = (token.token.expires_at.as_second() - token.token.created_at.as_second()) / 86_400;
    assert_eq!(days, 365);

    app.get("/api/me")
        .header("accept", "application/json")
        .token(&token.plain_text)
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");
    app.get("/api/write")
        .header("accept", "application/json")
        .token(&token.plain_text)
        .await
        .assert_status(403);
}

#[tokio::test]
async fn the_all_scopes_scope_grants_every_scope() {
    let app = app();
    let taylor = taylor(&app).await;
    personal_client(&app).await;

    let token = app
        .scope(async || passport::create_token(taylor.id, "Everything", [passport::ALL_SCOPES]).await)
        .await
        .unwrap();

    app.get("/api/write")
        .header("accept", "application/json")
        .token(&token.plain_text)
        .await
        .assert_ok()
        .assert_json_path("can_write", true);
}

#[tokio::test]
async fn oauth_clients_cant_ask_for_every_scope() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;

    let response = app.get(authorize_url(&client_id, "*")).acting_as(&taylor).await;
    assert_eq!(redirect_param(&response, "error").as_deref(), Some("invalid_scope"));
}

#[tokio::test]
async fn tokens_need_the_personal_access_client_and_known_scopes() {
    let app = app();
    let taylor = taylor(&app).await;

    let missing = app
        .scope(async || passport::create_token(taylor.id, "Script", ["mcp:read"]).await)
        .await;
    assert!(missing.is_err(), "there's no personal access client yet");

    personal_client(&app).await;
    let unknown = app
        .scope(async || passport::create_token(taylor.id, "Script", ["nonsense"]).await)
        .await;
    assert!(unknown.is_err());
}

#[tokio::test]
async fn users_list_and_revoke_their_tokens_apart_from_connections() {
    let app = app();
    let taylor = taylor(&app).await;
    personal_client(&app).await;
    connect(&app, &taylor, "mcp:use").await;

    let token = app
        .scope(async || passport::create_token(taylor.id, "Script", ["mcp:read"]).await)
        .await
        .unwrap();

    let (tokens, connections) = app
        .scope(async || {
            Ok::<_, laravel::Error>((
                passport::tokens(taylor.id).await?,
                passport::connections(taylor.id).await?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(tokens.len(), 1, "the OAuth token isn't a personal one");
    assert_eq!(connections.len(), 1, "the personal token isn't a connection");
    assert_eq!(connections[0].name, "Claude");

    let id = token.token.id.clone();
    let revoked = app
        .scope(async || passport::revoke_token(taylor.id, &id).await)
        .await
        .unwrap();
    assert!(revoked);
    let again = app
        .scope(async || passport::revoke_token(taylor.id, &id).await)
        .await
        .unwrap();
    assert!(!again);

    app.get("/api/me")
        .header("accept", "application/json")
        .token(&token.plain_text)
        .await
        .assert_status(401);
}

#[tokio::test]
async fn the_personal_access_client_works_at_no_endpoint() {
    let app = app();
    app.command("migrate").await.assert_successful();
    personal_client(&app).await;
    let client = app
        .scope(async || passport::personal_access_client().await)
        .await
        .unwrap()
        .expect("the command made it");
    assert!(!client.confidential());

    app.post("/oauth/token")
        .form(json!({ "grant_type": "client_credentials", "client_id": client.id.to_string() }))
        .await
        .assert_status(400)
        .assert_json_path("error", "unauthorized_client");
}
