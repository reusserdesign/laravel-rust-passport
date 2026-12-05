mod support;

use laravel::testing::prelude::*;
use passport::PassportConfig;
use support::*;

fn json_api_app() -> Application {
    app_with(|config| config.section_mut::<PassportConfig>().json_api = true)
}

fn get(app: &Application, user: &User, path: &str) -> laravel::testing::TestRequest {
    app.get(path).header("accept", "application/json").acting_as(user)
}

#[tokio::test]
async fn the_json_api_is_off_unless_enabled() {
    let app = app();
    let taylor = taylor(&app).await;

    get(&app, &taylor, "/oauth/clients").await.assert_not_found();
}

#[tokio::test]
async fn users_manage_their_own_clients() {
    let app = json_api_app();
    let taylor = taylor(&app).await;

    let created = app
        .post("/oauth/clients")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .json(json!({ "name": "Dashboard", "redirect_uris": ["https://dash.example/callback"] }))
        .await;
    created
        .assert_created()
        .assert_json_path("name", "Dashboard")
        .assert_json_path("owner_type", "App\\Models\\User")
        .assert_json_path("owner_id", taylor.id)
        .assert_json_missing_path("secret");
    assert_eq!(created.json()["plain_secret"].as_str().unwrap().len(), 64);
    let id = created.json()["id"].as_str().unwrap().to_owned();

    get(&app, &taylor, "/oauth/clients")
        .await
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.id", id.as_str());

    app.put(format!("/oauth/clients/{id}"))
        .header("accept", "application/json")
        .acting_as(&taylor)
        .json(json!({ "name": "Renamed", "redirect_uris": ["https://dash.example/cb"] }))
        .await
        .assert_ok()
        .assert_json_path("name", "Renamed")
        .assert_json_path("redirect_uris", json!(["https://dash.example/cb"]));

    app.delete(format!("/oauth/clients/{id}"))
        .header("accept", "application/json")
        .acting_as(&taylor)
        .await
        .assert_no_content();
    get(&app, &taylor, "/oauth/clients").await.assert_json_count(0);
}

#[tokio::test]
async fn new_clients_need_a_name_and_valid_redirect_uris() {
    let app = json_api_app();
    let taylor = taylor(&app).await;

    app.post("/oauth/clients")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .json(json!({ "name": "", "redirect_uris": ["https://ok.example"] }))
        .await
        .assert_status(422)
        .assert_invalid(&["name"]);
    app.post("/oauth/clients")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .json(json!({ "name": "Bad", "redirect_uris": ["https://ok.example/#fragment"] }))
        .await
        .assert_status(422)
        .assert_invalid(&["redirect_uris"]);
}

#[tokio::test]
async fn users_cant_touch_other_users_clients() {
    let app = json_api_app();
    let taylor = taylor(&app).await;
    let other = app
        .scope(async || {
            laravel::model::create!(User {
                name: "Abigail",
                email: "abigail@example.com",
                password: None::<laravel::hash::PasswordHash>,
            })
            .await
        })
        .await
        .unwrap();
    let theirs = app
        .scope(async || {
            passport::clients::create_authorization_code_client(
                "Theirs",
                vec![REDIRECT_URI.into()],
                true,
                Some(other.id),
            )
            .await
        })
        .await
        .unwrap();
    let path = format!("/oauth/clients/{}", theirs.client.id);

    get(&app, &taylor, "/oauth/clients").await.assert_json_count(0);
    app.delete(&path)
        .header("accept", "application/json")
        .acting_as(&taylor)
        .await
        .assert_not_found();
    app.put(&path)
        .header("accept", "application/json")
        .acting_as(&taylor)
        .json(json!({ "name": "Mine now", "redirect_uris": [REDIRECT_URI] }))
        .await
        .assert_not_found();
}

#[tokio::test]
async fn the_scopes_are_listed() {
    let app = json_api_app();
    let taylor = taylor(&app).await;

    get(&app, &taylor, "/oauth/scopes")
        .await
        .assert_ok()
        .assert_json_path("0.id", "mcp:use")
        .assert_json_count(3);
}

#[tokio::test]
async fn users_see_and_revoke_the_tokens_they_granted() {
    let app = json_api_app();
    let taylor = taylor(&app).await;
    let (_, tokens) = connect(&app, &taylor, "mcp:use").await;

    let listed = get(&app, &taylor, "/oauth/tokens").await;
    listed
        .assert_ok()
        .assert_json_count(1)
        .assert_json_path("0.client.name", "Claude");
    let id = listed.json()[0]["id"].as_str().unwrap().to_owned();

    app.delete(format!("/oauth/tokens/{id}"))
        .header("accept", "application/json")
        .acting_as(&taylor)
        .await
        .assert_no_content();
    api(&app, "/api/me", &tokens["access_token"]).await.assert_status(401);
    app.delete(format!("/oauth/tokens/{id}"))
        .header("accept", "application/json")
        .acting_as(&taylor)
        .await
        .assert_not_found();
}

#[tokio::test]
async fn users_make_and_revoke_personal_access_tokens() {
    let app = json_api_app();
    let taylor = taylor(&app).await;
    app.command("passport:client --personal").await.assert_successful();

    let created = app
        .post("/oauth/personal-access-tokens")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .json(json!({ "name": "Deploy", "scopes": ["mcp:read"] }))
        .await;
    created.assert_created().assert_json_path("token.name", "Deploy");
    let plain = created.json()["accessToken"].clone();
    let id = created.json()["token"]["id"].as_str().unwrap().to_owned();
    api(&app, "/api/me", &plain).await.assert_ok();

    get(&app, &taylor, "/oauth/personal-access-tokens")
        .await
        .assert_json_count(1);
    get(&app, &taylor, "/oauth/tokens").await.assert_json_count(0);

    app.delete(format!("/oauth/personal-access-tokens/{id}"))
        .header("accept", "application/json")
        .acting_as(&taylor)
        .await
        .assert_no_content();
    api(&app, "/api/me", &plain).await.assert_status(401);

    app.post("/oauth/personal-access-tokens")
        .header("accept", "application/json")
        .acting_as(&taylor)
        .json(json!({ "name": "Root", "scopes": ["admin"] }))
        .await
        .assert_status(422)
        .assert_invalid(&["scopes"]);
}

#[tokio::test]
async fn guests_get_a_401() {
    let app = json_api_app();
    taylor(&app).await;

    app.get("/oauth/clients")
        .header("accept", "application/json")
        .await
        .assert_status(401);
}
