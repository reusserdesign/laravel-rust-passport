use std::future::Future;

use laravel::auth::Authenticatable;

use crate::models::Client;

/// What Passport needs from the application's user model.
///
/// ```ignore
/// impl passport::OAuthUser for User {
///     async fn find_oauth_user(id: i64) -> laravel::Result<Option<Self>> {
///         Self::find(id).await
///     }
///
///     fn may_connect(&self, _client: &passport::Client) -> bool {
///         self.is_staff
///     }
/// }
/// ```
pub trait OAuthUser: Authenticatable<Id = i64> + Clone + Send + Sync + 'static {
    /// Find the user an access token acts for.
    fn find_oauth_user(id: i64) -> impl Future<Output = laravel::Result<Option<Self>>> + Send;

    /// Whether this user may connect `client` at all, such as only staff. Checked when the
    /// consent screen opens and again when the user approves, and for every request with a token.
    fn may_connect(&self, _client: &Client) -> bool {
        true
    }
}
