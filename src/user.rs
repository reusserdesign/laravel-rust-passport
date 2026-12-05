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

    /// Find the user a password grant request names as `username`, such as by email address, as
    /// Laravel Passport's `findForPassport` does. Only the password grant calls it; the default
    /// fails, so an application that turns the grant on implements it.
    fn find_for_passport(_username: &str) -> impl Future<Output = laravel::Result<Option<Self>>> + Send {
        async {
            Err(laravel::Error::msg(
                "Implement OAuthUser::find_for_passport to use the password grant.",
            ))
        }
    }

    /// Whether `password` is this user's, for the password grant, as Laravel Passport's
    /// `validateForPassportPasswordGrant` does. The default checks it against the user's password
    /// hash, taking as long when there's none.
    fn validate_for_passport_password_grant(&self, password: &str) -> impl Future<Output = bool> + Send {
        async move {
            match self.auth_password() {
                Some(hash) => laravel::hash::check(password, hash).await,
                None => {
                    let _ = laravel::hash::make(password).await;
                    false
                }
            }
        }
    }
}
