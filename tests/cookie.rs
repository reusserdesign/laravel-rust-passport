mod support;

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use support::*;

/// A cookie's value as the browser holds it, still encrypted.
fn sent(response: &TestResponse, name: &str) -> Option<String> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next()?.split_once('='))
        .find(|(sent, _)| *sent == name)
        .map(|(_, value)| value.to_owned())
}

/// What Axios puts in `X-XSRF-TOKEN`: the `XSRF-TOKEN` cookie, URL-decoded.
fn xsrf_header(response: &TestResponse) -> String {
    let raw = sent(response, "XSRF-TOKEN").expect("the web group sets the XSRF cookie");
    url::form_urlencoded::parse(format!("v={}", raw.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .unwrap()
}

#[tokio::test]
async fn the_applications_javascript_calls_its_api_with_the_cookie() {
    let app = app();
    let taylor = taylor(&app).await;

    let page = app.get("/login").acting_as(&taylor).await;
    page.assert_ok();
    let cookie = format!(
        "laravel_token={}",
        sent(&page, "laravel_token").expect("signed-in pages set the API cookie")
    );
    let xsrf = xsrf_header(&page);

    app.get("/api/me")
        .header("accept", "application/json")
        .header("cookie", &cookie)
        .header("x-xsrf-token", &xsrf)
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");
    app.get("/api/write")
        .header("accept", "application/json")
        .header("cookie", &cookie)
        .header("x-xsrf-token", &xsrf)
        .await
        .assert_ok()
        .assert_json_path("can_write", true);
}

#[tokio::test]
async fn the_cookie_needs_the_sessions_csrf_token() {
    let app = app();
    let taylor = taylor(&app).await;
    let page = app.get("/login").acting_as(&taylor).await;
    let cookie = format!("laravel_token={}", sent(&page, "laravel_token").unwrap());

    app.get("/api/me")
        .header("accept", "application/json")
        .header("cookie", &cookie)
        .await
        .assert_status(401);
    app.get("/api/me")
        .header("accept", "application/json")
        .header("cookie", &cookie)
        .header("x-csrf-token", "not-the-token")
        .await
        .assert_status(401);

    let csrf = page.cookie("XSRF-TOKEN").expect("the session's CSRF token");
    app.get("/api/me")
        .header("accept", "application/json")
        .header("cookie", &cookie)
        .header("x-csrf-token", &csrf)
        .await
        .assert_ok();
}

#[tokio::test]
async fn guests_and_other_requests_get_no_cookie() {
    let app = app();
    let taylor = taylor(&app).await;

    assert!(app.get("/login").await.cookie("laravel_token").is_none());
    assert!(
        app.post("/oauth/authorize/deny")
            .acting_as(&taylor)
            .await
            .cookie("laravel_token")
            .is_none()
    );
}

#[tokio::test]
async fn signing_out_takes_the_cookie_away() {
    let app = app();
    let taylor = taylor(&app).await;
    let page = app.get("/login").acting_as(&taylor).await;
    let cookie = format!("laravel_token={}", sent(&page, "laravel_token").unwrap());

    let signed_out = app.get("/login").header("cookie", &cookie).await;
    signed_out.assert_cookie_expired("laravel_token");
}

#[tokio::test]
async fn other_encrypted_values_dont_pass_for_the_cookie() {
    let app = app();
    let taylor = taylor(&app).await;
    let page = app.get("/login").acting_as(&taylor).await;
    let csrf = page.cookie("XSRF-TOKEN").unwrap();

    // A value the application encrypted for some other purpose, holding the right fields.
    let forged = app
        .scope(async || {
            laravel::crypt::encrypt(json!({ "sub": taylor.id.to_string(), "csrf": csrf, "expiry": i64::MAX }))
        })
        .await
        .unwrap();
    app.get("/api/me")
        .header("accept", "application/json")
        .header("cookie", format!("laravel_token={forged}"))
        .header("x-csrf-token", &csrf)
        .await
        .assert_status(401);
}

#[tokio::test]
async fn an_unencrypted_xsrf_header_is_read_as_it_is() {
    let app = app();
    let taylor = taylor(&app).await;
    let page = app.get("/login").acting_as(&taylor).await;
    let cookie = format!("laravel_token={}", sent(&page, "laravel_token").unwrap());
    let csrf = page.cookie("XSRF-TOKEN").unwrap();

    app.get("/api/me")
        .header("accept", "application/json")
        .header("cookie", &cookie)
        .header("x-xsrf-token", &csrf)
        .await
        .assert_ok();
}

#[tokio::test]
async fn javascript_refreshes_its_api_cookie() {
    let app = app();
    let taylor = taylor(&app).await;
    let page = app.get("/login").acting_as(&taylor).await;

    let refreshed = app
        .post("/oauth/token/refresh")
        .acting_as(&taylor)
        .with_cookies_from(&page)
        .await;
    refreshed.assert_ok().assert_see("Refreshed.");
    let cookie = format!(
        "laravel_token={}",
        sent(&refreshed, "laravel_token").expect("the refresh sets the API cookie")
    );

    app.get("/api/me")
        .header("accept", "application/json")
        .header("cookie", &cookie)
        .header("x-xsrf-token", xsrf_header(&page))
        .await
        .assert_ok()
        .assert_json_path("email", "taylor@example.com");
}

#[tokio::test]
async fn guests_cant_refresh_an_api_cookie() {
    let app = app();
    taylor(&app).await;

    app.post("/oauth/token/refresh")
        .header("accept", "application/json")
        .await
        .assert_status(401);
}
