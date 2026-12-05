//! The events Passport dispatches. Listen for them as for any event:
//!
//! ```ignore
//! #[laravel::event::listener]
//! async fn audit(event: laravel::event::Event<passport::AccessTokenCreated>) -> laravel::Result<()> {
//!     audit::record("token.created", &event.token_id).await
//! }
//! ```

use laravel::db::Builder;
use laravel::model::update;
use laravel::str::Uuid;

use crate::models::{AccessToken, RefreshToken};

/// Dispatched when Passport issues an access token, by any grant or by
/// [`create_token`](crate::create_token).
#[derive(Clone, Debug)]
pub struct AccessTokenCreated {
    pub token_id: String,
    /// The user the token acts for, or `None` for a client acting for itself.
    pub user_id: Option<i64>,
    pub client_id: Uuid,
}

/// Dispatched when Passport issues a refresh token.
#[derive(Clone, Debug)]
pub struct RefreshTokenCreated {
    /// The refresh token record's ID, the hash of the token.
    pub refresh_token_id: String,
    pub access_token_id: String,
}

/// Dispatched for each live access token Passport revokes: through `POST /oauth/revoke`, a
/// refresh, a disconnection, [`revoke_token`](crate::revoke_token), or a reused code or refresh
/// token ending a grant.
#[derive(Clone, Debug)]
pub struct AccessTokenRevoked {
    pub token_id: String,
    pub user_id: Option<i64>,
    pub client_id: Uuid,
}

/// Revoke the access tokens `tokens` selects, and the refresh tokens that could replace them,
/// dispatching [`AccessTokenRevoked`] for each that was live. Returns how many were.
pub(crate) async fn revoke_tokens(tokens: Builder<AccessToken>) -> laravel::Result<u64> {
    let live = tokens.clone().filter(AccessToken::revoked.eq(false)).get().await?;
    let ids: Vec<String> = tokens.pluck(AccessToken::id).await?;
    update!(RefreshToken::query().filter(RefreshToken::access_token_id.is_in(&ids)) { revoked: true }).await?;
    if live.is_empty() {
        return Ok(0);
    }
    let live_ids: Vec<String> = live.iter().map(|token| token.id.clone()).collect();
    update!(AccessToken::query().filter(AccessToken::id.is_in(&live_ids)) { revoked: true }).await?;

    // Every token is revoked before any listener runs, so a failing listener can't leave one
    // live. The first error is returned, as Laravel does.
    let mut result = Ok(());
    for token in &live {
        let dispatched = laravel::event::dispatch(AccessTokenRevoked {
            token_id: token.id.clone(),
            user_id: token.user_id,
            client_id: token.client_id,
        })
        .await;
        if result.is_ok() {
            result = dispatched;
        }
    }
    result.map(|()| live.len() as u64)
}
