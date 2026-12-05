//! Upgrading a database version 0.2 of this package made. Ignored by default: it needs one,
//! which `UPGRADE_DATABASE_URL` names, with the connected client and tokens version 0.2 issued
//! in the JSON file `UPGRADE_OUT` names, signed with the key file `UPGRADE_PRIVATE_KEY` names.

mod support;

use laravel::config::database::ConnectionConfig;
use laravel::testing::prelude::*;
use passport::Client;
use support::*;

#[tokio::test]
#[ignore = "needs a database version 0.2 made"]
async fn a_version_0_2_database_upgrades_and_its_tokens_keep_working() {
    let url = std::env::var("UPGRADE_DATABASE_URL").unwrap();
    let seeded: Value =
        serde_json::from_str(&std::fs::read_to_string(std::env::var("UPGRADE_OUT").unwrap()).unwrap()).unwrap();
    let private_key = std::fs::read_to_string(std::env::var("UPGRADE_PRIVATE_KEY").unwrap()).unwrap();
    let app = app_with(move |config| {
        let mut connection = ConnectionConfig::new(url);
        connection.max_connections = 1;
        config.database.add_connection("app", connection);
        config.app.key = Some("base64:L/YRJ4kfyej97ZAylaL/6Q/tPTxNcjhBCFrK0War99c=".into());
        config.section_mut::<passport::PassportConfig>().private_key = Some(private_key);
    });

    app.command("migrate").await.assert_successful();

    let client_id = seeded["client_id"].as_str().unwrap().to_owned();
    let client = app
        .scope(async || Client::find_active(&client_id).await)
        .await
        .unwrap()
        .expect("the client survives");
    assert_eq!(client.name, "Claude");
    assert!(client.registered);
    assert!(client.has_grant_type("refresh_token"));

    // The access token version 0.2 issued still works.
    api(&app, "/api/me", &seeded["tokens"]["access_token"])
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");

    // So does its refresh token, which now gets one in Laravel Passport's format.
    let refreshed = refresh(&app, &client_id, seeded["tokens"]["refresh_token"].as_str().unwrap()).await;
    refreshed.assert_ok();
    let refresh_token = refreshed.json()["refresh_token"].as_str().unwrap().to_owned();
    assert!(refresh_token.starts_with("def50200"));
    api(&app, "/api/me", &refreshed.json()["access_token"])
        .await
        .assert_ok();
    refresh(&app, &client_id, &refresh_token).await.assert_ok();
}
