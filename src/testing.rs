//! Helpers for an application's tests to call routes guarded by Passport without an OAuth flow,
//! as Laravel Passport's `Passport::actingAs` and `actingAsClient` do. Turn on the `testing`
//! feature in `dev-dependencies` to use them.
//!
//! Each returns a real access token, so scopes, [`Scopes::client`](crate::Scopes::client), and
//! [`token`](crate::token) behave as in production:
//!
//! ```ignore
//! let token = passport::testing::acting_as(&app, &user, ["orders"]).await;
//! app.get("/api/orders").token(&token).await.assert_ok();
//! ```

use laravel::Application;
use laravel::model::create;

use crate::models::JsonText;
use crate::{Client, OAuthUser, issue_token};

/// The name of the client the helpers' tokens belong to.
const CLIENT_NAME: &str = "Passport testing";

/// An access token acting for `user`, with `scopes`.
///
/// # Panics
///
/// Panics when a scope isn't registered, or the token can't be issued.
pub async fn acting_as<U: OAuthUser>(
    app: &Application,
    user: &U,
    scopes: impl IntoIterator<Item = impl Into<String>>,
) -> String {
    let user_id = user.auth_id();
    let scopes: Vec<String> = scopes.into_iter().map(Into::into).collect();
    app.scope(async move || {
        let client = test_client().await?;
        issue_token(&client, Some(user_id), scopes).await
    })
    .await
    .expect("Passport couldn't issue the test token")
}

/// An access token `client` holds for itself, as from the client credentials grant, with
/// `scopes`. Without a client, it belongs to one made for tests.
///
/// # Panics
///
/// Panics when a scope isn't registered, or the token can't be issued.
pub async fn acting_as_client(
    app: &Application,
    client: Option<&Client>,
    scopes: impl IntoIterator<Item = impl Into<String>>,
) -> String {
    let client = client.cloned();
    let scopes: Vec<String> = scopes.into_iter().map(Into::into).collect();
    app.scope(async move || {
        let client = match client {
            Some(client) => client,
            None => test_client().await?,
        };
        issue_token(&client, None, scopes).await
    })
    .await
    .expect("Passport couldn't issue the test token")
}

/// The client made for tests, created the first time. It has no grant types, so it gets no
/// tokens from any endpoint.
async fn test_client() -> laravel::Result<Client> {
    if let Some(client) = Client::query().filter(Client::name.eq(CLIENT_NAME)).first().await? {
        return Ok(client);
    }
    create!(Client {
        name: CLIENT_NAME,
        secret: None::<laravel::hash::PasswordHash>,
        redirect_uris: JsonText(Vec::<String>::new()),
        grant_types: JsonText(Vec::<String>::new()),
        revoked: false,
    })
    .await
}
