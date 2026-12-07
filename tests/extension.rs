mod support;

use laravel::testing::prelude::*;
use passport::PassportConfig;
use passport::extension::{Authorization, BoxFuture, Extension, Fields, IssuedToken};
use support::*;

/// Carries the request's `nonce` in the code, and answers with what it was given.
struct Echo;

impl Extension for Echo {
    fn authorization<'a>(&'a self, authorization: &'a Authorization<'a>) -> BoxFuture<'a, laravel::Result<Fields>> {
        Box::pin(async move {
            let mut fields = Fields::new();
            if let Some(nonce) = authorization.param("nonce") {
                fields.insert("nonce".to_owned(), json!(nonce));
            }
            Ok(fields)
        })
    }

    fn token_response<'a>(&'a self, issued: &'a IssuedToken<'a>) -> BoxFuture<'a, laravel::Result<Fields>> {
        Box::pin(async move {
            let mut fields = Fields::new();
            fields.insert(
                "echo".to_owned(),
                json!({
                    "grant_type": issued.grant_type,
                    "user_id": issued.user_id,
                    "scopes": issued.scopes,
                    "nonce": issued.authorization.get("nonce"),
                    "signed": issued.keys.verify_signature(issued.access_token).is_some(),
                }),
            );
            fields.insert("access_token".to_owned(), json!("replaced"));
            Ok(fields)
        })
    }
}

fn app_with_echo() -> Application {
    app_with(|config| config.section_mut::<PassportConfig>().extensions.push(Echo))
}

#[tokio::test]
async fn extensions_carry_fields_through_the_code_into_the_token_response() {
    let app = app_with_echo();
    let taylor = taylor(&app).await;
    let client_id = register(&app).await;
    let url = format!("{}&nonce=n-0S6_WzA2Mj", authorize_url(&client_id, "mcp:read"));
    let (screen, auth_token) = consent(&app, &taylor, &url).await;
    let approved = approve(&app, &taylor, &screen, json!({ "auth_token": auth_token })).await;
    let code = redirect_param(&approved, "code").unwrap();

    let tokens = exchange(&app, &client_id, &code).await;

    tokens.assert_ok();
    let tokens = tokens.json();
    assert_eq!(
        tokens["echo"],
        json!({
            "grant_type": "authorization_code",
            "user_id": taylor.id,
            "scopes": ["mcp:read"],
            "nonce": "n-0S6_WzA2Mj",
            "signed": true,
        })
    );
    assert_ne!(
        tokens["access_token"], "replaced",
        "extensions can't replace Passport's fields"
    );
    api(&app, "/api/me", &tokens["access_token"]).await.assert_ok();
}

#[tokio::test]
async fn other_grants_reach_extensions_without_code_fields() {
    let app = app_with_echo();
    let taylor = taylor(&app).await;
    let (client_id, tokens) = connect(&app, &taylor, "mcp:read").await;

    let refreshed = refresh(&app, &client_id, tokens["refresh_token"].as_str().unwrap()).await;

    refreshed.assert_ok();
    assert_eq!(refreshed.json()["echo"]["grant_type"], "refresh_token");
    assert_eq!(refreshed.json()["echo"]["nonce"], Value::Null);
}

#[tokio::test]
async fn without_extensions_token_responses_are_unchanged() {
    let app = app();
    let taylor = taylor(&app).await;

    let (_, tokens) = connect(&app, &taylor, "mcp:read").await;

    let mut fields: Vec<&str> = tokens.as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        ["access_token", "expires_in", "refresh_token", "scope", "token_type"]
    );
}
