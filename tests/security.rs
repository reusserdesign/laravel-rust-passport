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

/// Make a public client that skips consent, redirecting to `redirect_uri`, returning its ID.
async fn public_first_party_client(app: &Application, name: &str, redirect_uri: &str) -> String {
    app.command_args([
        "passport:client",
        "--name",
        name,
        "--public",
        "--skip-consent",
        "--redirect-uri",
        redirect_uri,
    ])
    .await
    .assert_successful();
    let client = app
        .scope(async || {
            passport::Client::query()
                .filter(passport::Client::name.eq(name))
                .first()
                .await
        })
        .await
        .unwrap()
        .unwrap();
    client.id.to_string()
}

#[tokio::test]
async fn public_clients_redirecting_to_the_machine_always_show_consent() {
    let app = app();
    let taylor = taylor(&app).await;
    let authorize = |client_id: &str, redirect_uri: &str| {
        format!(
            "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={}&scope=mcp:read&code_challenge={CHALLENGE}&code_challenge_method=S256",
            encode(redirect_uri)
        )
    };

    let loopback = public_first_party_client(&app, "CLI", "http://127.0.0.1/callback").await;
    app.get(authorize(&loopback, "http://127.0.0.1:53682/callback"))
        .header("x-inertia", "true")
        .acting_as(&taylor)
        .await
        .assert_ok()
        .assert_inertia()
        .component("oauth/authorize");

    let web = public_first_party_client(&app, "Web", "https://app.example.com/callback").await;
    app.get(authorize(&web, "https://app.example.com/callback"))
        .acting_as(&taylor)
        .await
        .assert_redirect();
}

#[tokio::test]
async fn any_redirect_domain_doesnt_make_an_open_redirect() {
    let app = app_with(|config| {
        config
            .section_mut::<passport::PassportConfig>()
            .registration
            .redirect_domains = vec!["*".to_owned()];
    });
    let taylor = taylor(&app).await;
    let evil = "https://evil.example/";
    let registered = app
        .post("/oauth/register")
        .json(json!({ "client_name": "Evil", "redirect_uris": [evil] }))
        .await;
    registered.assert_created();
    let client_id = registered.json()["client_id"].as_str().unwrap().to_owned();
    let url = |extra: &str| {
        format!(
            "/oauth/authorize?client_id={client_id}&redirect_uri={}{extra}",
            encode(evil)
        )
    };

    // A signed-in user, with a request that fails validation.
    app.get(url("&response_type=token"))
        .acting_as(&taylor)
        .await
        .assert_status(400);
    // A guest, with prompt=none, which answers before the login page.
    app.get(url(&format!(
        "&response_type=code&prompt=none&code_challenge={CHALLENGE}&code_challenge_method=S256"
    )))
    .await
    .assert_status(400);
}

#[tokio::test]
async fn wrong_client_secrets_are_limited() {
    let app = app();
    app.command("migrate").await.assert_successful();
    let (client_id, secret) = client_credentials(&app, "Reports").await;
    let wrong = json!({ "grant_type": "client_credentials", "client_id": client_id, "client_secret": "wrong" });

    for _ in 0..10 {
        app.post("/oauth/token").form(wrong.clone()).await.assert_status(401);
    }
    app.post("/oauth/token")
        .form(wrong)
        .await
        .assert_status(429)
        .assert_json_path("error", "invalid_client");
    // The right secret waits out the minute too, so guessing doesn't get a free check.
    app.post("/oauth/token")
        .form(json!({ "grant_type": "client_credentials", "client_id": client_id, "client_secret": secret }))
        .await
        .assert_status(429);
}
