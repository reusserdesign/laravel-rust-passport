mod support;

use laravel::event;
use passport::{AccessTokenCreated, AccessTokenRevoked, RefreshTokenCreated};
use support::*;

#[tokio::test]
async fn issuing_and_revoking_tokens_dispatches_events() {
    let app = app();
    let taylor = taylor(&app).await;
    let events = app.scope(async || event::fake()).await;

    let (client_id, tokens) = connect(&app, &taylor, "mcp:use").await;
    events.assert_dispatched_times::<AccessTokenCreated>(1);
    events.assert_dispatched_where::<AccessTokenCreated>(|event| event.user_id == Some(taylor.id));
    events.assert_dispatched_times::<RefreshTokenCreated>(1);
    events.assert_not_dispatched::<AccessTokenRevoked>();

    // A refresh revokes the token it replaces.
    let refreshed = refresh(&app, &client_id, tokens["refresh_token"].as_str().unwrap()).await;
    refreshed.assert_ok();
    events.assert_dispatched_times::<AccessTokenCreated>(2);
    events.assert_dispatched_times::<AccessTokenRevoked>(1);

    // Reusing the spent refresh token ends the grant: only the live token is revoked again.
    refresh(&app, &client_id, tokens["refresh_token"].as_str().unwrap())
        .await
        .assert_status(400);
    events.assert_dispatched_times::<AccessTokenRevoked>(2);

    // Disconnecting has no live token left to revoke.
    let client = client_id.parse().unwrap();
    app.scope(async || passport::disconnect(taylor.id, client).await)
        .await
        .unwrap();
    events.assert_dispatched_times::<AccessTokenRevoked>(2);
}
