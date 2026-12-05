//! Sharing a database with a Laravel application running Laravel Passport. Ignored by default:
//! it needs a PHP application, and `PASSPORT_PHP_APP` naming its directory, whose
//! `database/database.sqlite`, `APP_KEY`, and `storage/oauth-private.key` it uses, and whose
//! `php-tokens.json` holds tokens PHP issued. It writes the tokens it issues to
//! `rust-tokens.json` there, for PHP to use in turn. Mark the test application's own
//! `0001_01_01_000001_create_sessions_table` as run in PHP's `migrations` table first: Laravel's
//! users migration already made `sessions`.

mod support;

use laravel::config::database::ConnectionConfig;
use laravel::testing::prelude::*;
use support::*;

fn php_app() -> std::path::PathBuf {
    std::env::var("PASSPORT_PHP_APP")
        .expect("PASSPORT_PHP_APP names the PHP application")
        .into()
}

fn env_value(dir: &std::path::Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(".env"))
        .unwrap()
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name}=")))
        .unwrap()
        .trim_matches('"')
        .to_owned()
}

#[tokio::test]
#[ignore = "needs a PHP application with Laravel Passport"]
async fn tokens_move_between_php_and_rust() {
    let dir = php_app();
    let database = dir.join("database/database.sqlite");
    let key = env_value(&dir, "APP_KEY");
    let private_key = std::fs::read_to_string(dir.join("storage/oauth-private.key")).unwrap();
    let php: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("php-tokens.json")).unwrap()).unwrap();

    let app = app_with(move |config| {
        let mut connection = ConnectionConfig::new(format!("sqlite://{}", database.display()));
        connection.max_connections = 1;
        config.database.add_connection("app", connection);
        config.app.key = Some(key);
        config.section_mut::<passport::PassportConfig>().private_key = Some(private_key);
    });

    // PHP's migrations made Passport's tables; ours add only this package's columns.
    app.command("migrate").await.assert_successful();

    // An access token PHP issued reaches a Rust route.
    api(&app, "/api/me", &php["access_token"])
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");

    // A refresh token PHP issued refreshes here, with the secret PHP hashed.
    let refreshed = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": "refresh_token",
            "client_id": php["client_id"],
            "client_secret": php["client_secret"],
            "refresh_token": php["refresh_token"],
        }))
        .await;
    refreshed.assert_ok();
    let rust = refreshed.json();
    assert!(rust["refresh_token"].as_str().unwrap().starts_with("def50200"));

    std::fs::write(
        dir.join("rust-tokens.json"),
        serde_json::to_string_pretty(&json!({
            "access_token": rust["access_token"],
            "refresh_token": rust["refresh_token"],
        }))
        .unwrap(),
    )
    .unwrap();
}
