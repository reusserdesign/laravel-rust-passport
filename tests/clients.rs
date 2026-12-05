mod support;

use laravel::model::update;
use laravel::testing::prelude::*;
use passport::models::{AccessToken, Client};
use support::*;

#[tokio::test]
async fn registration_creates_a_public_client() {
    let app = app();
    taylor(&app).await;

    let response = app
        .post("/oauth/register")
        .json(json!({ "client_name": "Claude", "redirect_uris": [REDIRECT_URI], "logo_uri": "https://claude.ai/logo.png" }))
        .await;
    response
        .assert_created()
        .assert_json_path("client_name", "Claude")
        .assert_json_path("token_endpoint_auth_method", "none")
        .assert_json_path("grant_types", json!(["authorization_code", "refresh_token"]))
        .assert_json_path("logo_uri", "https://claude.ai/logo.png")
        .assert_json_missing_path("client_secret");

    let id = response.json()["client_id"].as_str().unwrap().to_owned();
    let client = app
        .scope(async || Client::find_active(&id).await)
        .await
        .unwrap()
        .unwrap();
    assert!(client.registered);
    assert!(!client.confidential());
}

#[tokio::test]
async fn registration_refuses_redirects_off_the_permitted_domains() {
    let app = app();
    taylor(&app).await;

    for uris in [
        json!(["https://claude.ai.evil.com/cb"]),
        json!(["https://user:pass@claude.ai/cb"]),
        json!([format!("https://claude.ai/{}", "a".repeat(1025))]),
        json!(vec!["https://claude.ai/cb"; 11]),
        json!([]),
    ] {
        app.post("/oauth/register")
            .json(json!({ "client_name": "Evil", "redirect_uris": uris }))
            .await
            .assert_status(400)
            .assert_json_path("error", "invalid_redirect_uri");
    }

    let clients = app.scope(async || Client::query().count().await).await.unwrap();
    assert_eq!(clients, 0);
}

#[tokio::test]
async fn registration_is_throttled() {
    let app = app();
    taylor(&app).await;

    for _ in 0..10 {
        register(&app).await;
    }
    app.post("/oauth/register")
        .json(json!({ "redirect_uris": [REDIRECT_URI] }))
        .await
        .assert_status(429);
}

#[tokio::test]
async fn registration_can_be_turned_off() {
    let app = app_with(|config| config.section_mut::<passport::PassportConfig>().registration.enabled = false);
    taylor(&app).await;

    app.post("/oauth/register")
        .json(json!({ "redirect_uris": [REDIRECT_URI] }))
        .await
        .assert_not_found();
    app.get("/.well-known/oauth-authorization-server")
        .await
        .assert_json_missing_path("registration_endpoint");
}

#[tokio::test]
async fn first_party_clients_skip_consent_but_registered_ones_never_do() {
    let app = app();
    let taylor = taylor(&app).await;
    app.command_args([
        "passport:client",
        "--name",
        "Mobile",
        "--public",
        "--skip-consent",
        "--redirect-uri",
        REDIRECT_URI,
    ])
    .await
    .assert_successful();
    let mobile = app
        .scope(async || Client::query().first().await)
        .await
        .unwrap()
        .unwrap();

    let response = app
        .get(authorize_url(&mobile.id.to_string(), "mcp:use"))
        .acting_as(&taylor)
        .await;
    assert!(redirect_param(&response, "code").is_some());

    let registered = register(&app).await;
    app.scope(async || {
        let mut client = Client::find_active(&registered).await?.unwrap();
        laravel::model::update!(client { skips_consent: true }).await
    })
    .await
    .unwrap();
    consent(&app, &taylor, &authorize_url(&registered, "mcp:use")).await;
}

#[tokio::test]
async fn confidential_clients_get_tokens_for_themselves() {
    let app = app();
    taylor(&app).await;
    let output = app
        .command_args(["passport:client", "--name", "Reports", "--client-credentials"])
        .await;
    output.assert_successful();
    let client = app
        .scope(async || Client::query().first().await)
        .await
        .unwrap()
        .unwrap();
    let stderr = output.error_output();
    let secret = stderr
        .lines()
        .skip_while(|line| !line.contains("Client secret"))
        .nth(1)
        .expect("the command prints the secret")
        .trim()
        .to_owned();

    app.post("/oauth/token")
        .form(
            json!({ "grant_type": "client_credentials", "client_id": client.id.to_string(), "client_secret": "wrong" }),
        )
        .await
        .assert_status(401);

    let tokens = app
        .post("/oauth/token")
        .header(
            "authorization",
            format!(
                "Basic {}",
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    format!("{}:{secret}", client.id)
                )
            ),
        )
        .form(json!({ "grant_type": "client_credentials", "scope": "mcp:read" }))
        .await;
    tokens.assert_ok().assert_json_missing_path("refresh_token");
    let access_token = tokens.json()["access_token"].as_str().unwrap().to_owned();

    app.get("/api/token")
        .header("accept", "application/json")
        .token(&access_token)
        .await
        .assert_ok()
        .assert_json_path("user_id", Value::Null);
    app.get("/api/me")
        .header("accept", "application/json")
        .token(&access_token)
        .await
        .assert_status(401);
}

#[tokio::test]
async fn revoked_clients_lose_their_tokens() {
    let app = app();
    let taylor = taylor(&app).await;
    let (client_id, tokens) = connect(&app, &taylor, "mcp:use").await;

    app.scope(async || {
        let mut client = Client::find_active(&client_id).await?.unwrap();
        laravel::model::update!(client { revoked: true }).await
    })
    .await
    .unwrap();

    app.get("/api/me")
        .header("accept", "application/json")
        .token(tokens["access_token"].as_str().unwrap())
        .await
        .assert_status(401);
}

#[tokio::test]
async fn pruning_deletes_old_registered_clients_without_live_tokens() {
    let app = app();
    let taylor = taylor(&app).await;
    let (connected, _) = connect(&app, &taylor, "mcp:use").await;
    let abandoned = register(&app).await;

    app.command("passport:prune-clients --days=0").await.assert_successful();
    let kept = app.scope(async || Client::query().count().await).await.unwrap();
    assert_eq!(kept, 2, "without --force the command only lists them");

    app.command("passport:prune-clients --days=0 --force")
        .await
        .assert_successful();
    let connected_left = app.scope(async || Client::find_active(&connected).await).await.unwrap();
    let abandoned_left = app.scope(async || Client::find_active(&abandoned).await).await.unwrap();
    assert!(connected_left.is_some());
    assert!(abandoned_left.is_none());
}

#[tokio::test]
async fn purging_keeps_tokens_that_can_still_be_refreshed() {
    let app = app();
    let taylor = taylor(&app).await;
    let (client_id, tokens) = connect(&app, &taylor, "mcp:use").await;
    refresh(&app, &client_id, tokens["refresh_token"].as_str().unwrap())
        .await
        .assert_ok();

    app.command("passport:purge --days=0").await.assert_successful();

    let remaining = app.scope(async || AccessToken::query().count().await).await.unwrap();
    assert_eq!(remaining, 1, "the revoked token goes, the live one stays");
}

#[tokio::test]
async fn client_only_routes_take_only_client_credentials_tokens() {
    let app = app();
    let taylor = taylor(&app).await;
    let (_, user_tokens) = connect(&app, &taylor, "mcp:use").await;
    let (client_id, secret) = client_credentials(&app, "Reports").await;
    let token = |scope: &'static str| {
        let (app, client_id, secret) = (&app, client_id.clone(), secret.clone());
        async move {
            let response = app
                .post("/oauth/token")
                .form(json!({
                    "grant_type": "client_credentials",
                    "client_id": client_id,
                    "client_secret": secret,
                    "scope": scope,
                }))
                .await;
            response.assert_ok();
            response.json()["access_token"].clone()
        }
    };

    api(&app, "/api/client", &token("mcp:read").await).await.assert_ok();
    api(&app, "/api/client", &token("mcp:write").await)
        .await
        .assert_status(403)
        .assert_header_contains("www-authenticate", "insufficient_scope");
    api(&app, "/api/client", &user_tokens["access_token"])
        .await
        .assert_status(401)
        .assert_header_contains("www-authenticate", "invalid_token");
}

#[tokio::test]
async fn purging_can_take_only_revoked_or_only_expired_tokens() {
    let app = app();
    let taylor = taylor(&app).await;
    app.command("passport:client --personal").await.assert_successful();
    let (revoked, expired) = app
        .scope(async || {
            let revoked = passport::create_token(taylor.id, "Revoked", ["mcp:read"]).await?;
            passport::revoke_token(taylor.id, &revoked.token.id).await?;
            let expired = passport::create_token(taylor.id, "Expired", ["mcp:read"]).await?;
            let past = laravel::now().timestamp() - laravel::time::SignedDuration::from_hours(2);
            update!(AccessToken::query().filter(AccessToken::id.eq(&expired.token.id)) { expires_at: past }).await?;
            Ok::<_, laravel::Error>((revoked.token.id, expired.token.id))
        })
        .await
        .unwrap();
    let exists = |id: String| {
        let app = &app;
        async move { app.scope(async || AccessToken::find(id).await).await.unwrap().is_some() }
    };

    // The expired token expired two hours ago, so a three hour window keeps it.
    app.command("passport:purge --expired --hours=3")
        .await
        .assert_successful();
    assert!(exists(expired.clone()).await);

    app.command("passport:purge --expired --hours=1")
        .await
        .assert_successful();
    assert!(!exists(expired).await);
    assert!(exists(revoked.clone()).await, "--expired leaves revoked tokens");

    app.command("passport:purge --revoked --days=0")
        .await
        .assert_successful();
    assert!(!exists(revoked).await);
}

#[tokio::test]
async fn installing_makes_the_personal_access_client_once() {
    let app = app_with(|config| {
        config.section_mut::<passport::PassportConfig>().private_key = Some("from the environment".to_owned());
    });
    app.command("migrate").await.assert_successful();

    let first = app.command("passport:install").await;
    first.assert_successful();
    assert!(format!("{}{}", first.output(), first.error_output()).contains("PASSPORT_PRIVATE_KEY"));
    app.command("passport:install").await.assert_successful();

    let clients = app.scope(async || Client::query().count().await).await.unwrap();
    assert_eq!(clients, 1);
    let client = app
        .scope(async || passport::personal_access_client().await)
        .await
        .unwrap();
    assert!(client.is_some());
}

#[tokio::test]
async fn a_new_secret_replaces_the_old_one() {
    let app = app();
    taylor(&app).await;
    let new = app
        .scope(async || passport::clients::create_client_credentials_client("Reports").await)
        .await
        .unwrap();
    let old_secret = new.plain_secret.clone().unwrap();
    let regenerated = app
        .scope(async || passport::clients::regenerate_secret(&new.client).await)
        .await
        .unwrap();
    let token = |secret: String| {
        app.post("/oauth/token").form(json!({
            "grant_type": "client_credentials",
            "client_id": new.client.id.to_string(),
            "client_secret": secret,
        }))
    };

    token(old_secret).await.assert_status(401);
    token(regenerated.plain_secret.unwrap()).await.assert_ok();
}

#[tokio::test]
async fn deleting_a_client_revokes_its_tokens() {
    let app = app();
    let taylor = taylor(&app).await;
    let (client_id, tokens) = connect(&app, &taylor, "mcp:use").await;

    app.scope(async || {
        let client = Client::find_active(&client_id).await?.unwrap();
        passport::clients::delete(&client).await
    })
    .await
    .unwrap();

    api(&app, "/api/me", &tokens["access_token"]).await.assert_status(401);
    let left = app.scope(async || Client::find_active(&client_id).await).await.unwrap();
    assert!(left.is_none());
}

#[tokio::test]
async fn the_client_command_makes_password_and_implicit_clients() {
    let app = app();
    taylor(&app).await;

    app.command_args(["passport:client", "--name", "CLI", "--password"])
        .await
        .assert_successful();
    app.command_args([
        "passport:client",
        "--name",
        "SPA",
        "--implicit",
        "--redirect-uri",
        REDIRECT_URI,
    ])
    .await
    .assert_successful();

    let clients = app
        .scope(async || Client::query().order_by(Client::name.asc()).get().await)
        .await
        .unwrap();
    assert_eq!(clients[0].name, "CLI");
    assert_eq!(clients[0].grant_types.0, ["password", "refresh_token"]);
    assert!(clients[0].confidential());
    assert_eq!(clients[1].grant_types.0, ["implicit"]);
    assert!(!clients[1].confidential());
}
