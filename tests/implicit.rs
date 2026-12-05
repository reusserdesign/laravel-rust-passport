mod support;

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use passport::PassportConfig;
use support::*;

const SPA: &str = "https://spa.example/callback";

fn implicit_app() -> Application {
    app_with(|config| config.section_mut::<PassportConfig>().implicit_grant = true)
}

async fn implicit_client(app: &Application) -> String {
    app.scope(async || passport::clients::create_implicit_client("SPA", vec![SPA.into()], None).await)
        .await
        .unwrap()
        .client
        .id
        .to_string()
}

fn token_url(client_id: &str, scope: &str) -> String {
    format!(
        "/oauth/authorize?response_type=token&client_id={client_id}&redirect_uri={}&scope={}&state=xyz",
        encode(SPA),
        encode(scope)
    )
}

/// A parameter of the redirect's fragment, where the implicit grant answers.
fn fragment_param(response: &TestResponse, name: &str) -> Option<String> {
    let location = url::Url::parse(response.header("location").expect("the response redirects")).unwrap();
    assert!(location.query().is_none(), "answers stay out of the query string");
    url::form_urlencoded::parse(location.fragment()?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

#[tokio::test]
async fn the_implicit_grant_is_off_unless_enabled() {
    let app = app();
    let taylor = taylor(&app).await;
    let client_id = implicit_client(&app).await;

    app.get(token_url(&client_id, "mcp:read"))
        .acting_as(&taylor)
        .await
        .assert_status(400);
}

#[tokio::test]
async fn approving_puts_a_token_in_the_fragment() {
    let app = implicit_app();
    let taylor = taylor(&app).await;
    let client_id = implicit_client(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &token_url(&client_id, "mcp:read")).await;

    let approved = approve(&app, &taylor, &screen, json!({ "auth_token": auth_token })).await;
    approved.assert_redirect();
    assert!(approved.header("location").unwrap().starts_with(SPA));
    assert_eq!(fragment_param(&approved, "state").as_deref(), Some("xyz"));
    assert_eq!(fragment_param(&approved, "token_type").as_deref(), Some("Bearer"));
    assert_eq!(fragment_param(&approved, "scope").as_deref(), Some("mcp:read"));
    assert!(fragment_param(&approved, "refresh_token").is_none());

    let token = Value::from(fragment_param(&approved, "access_token").unwrap());
    api(&app, "/api/me", &token)
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");
}

#[tokio::test]
async fn denying_puts_the_error_in_the_fragment() {
    let app = implicit_app();
    let taylor = taylor(&app).await;
    let client_id = implicit_client(&app).await;
    let (screen, auth_token) = consent(&app, &taylor, &token_url(&client_id, "mcp:read")).await;

    let denied = app
        .post("/oauth/authorize/deny")
        .acting_as(&taylor)
        .with_cookies_from(&screen)
        .form(json!({ "auth_token": auth_token }))
        .await;
    assert_eq!(fragment_param(&denied, "error").as_deref(), Some("access_denied"));
    assert_eq!(fragment_param(&denied, "state").as_deref(), Some("xyz"));
}

#[tokio::test]
async fn errors_before_consent_go_in_the_fragment() {
    let app = implicit_app();
    let taylor = taylor(&app).await;
    let client_id = implicit_client(&app).await;

    let response = app.get(token_url(&client_id, "admin")).acting_as(&taylor).await;
    assert_eq!(fragment_param(&response, "error").as_deref(), Some("invalid_scope"));
}

#[tokio::test]
async fn code_clients_cant_get_tokens_from_the_authorization_endpoint() {
    let app = implicit_app();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let url = format!(
        "/oauth/authorize?response_type=token&client_id={client_id}&redirect_uri={}&state=xyz",
        encode(REDIRECT_URI)
    );

    app.get(&url).acting_as(&taylor).await.assert_status(400);
}

#[tokio::test]
async fn discovery_lists_the_grant_when_it_is_on() {
    let app = implicit_app();

    let metadata = app.get("/.well-known/oauth-authorization-server").await.json();
    assert!(
        metadata["response_types_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("token"))
    );
    assert!(
        metadata["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("implicit"))
    );
}
