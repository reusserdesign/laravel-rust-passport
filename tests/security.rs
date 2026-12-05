mod support;

use laravel::model::update;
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
