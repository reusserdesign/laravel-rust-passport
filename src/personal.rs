//! Personal access tokens: long-lived tokens users make for themselves, such as to call the API
//! from a script, without an OAuth flow.

use serde::Serialize;

use crate::config::config;
use crate::keys::Keys;
use crate::models::{AccessToken, Client};
use crate::tokens::{Grant, issue};

/// The grant type that marks the client personal access tokens belong to. It works at no
/// endpoint: only [`create_token`] issues its tokens.
pub const PERSONAL_ACCESS: &str = "personal_access";

/// The scope that grants every other. Only personal access tokens may hold it.
pub const ALL_SCOPES: &str = "*";

/// A personal access token just made.
#[derive(Debug, Serialize)]
pub struct NewToken {
    /// The token itself, to show its user once: only its record is kept.
    pub plain_text: String,
    pub token: AccessToken,
}

/// Make a personal access token named `name` for `user_id`, such as one a user creates on a
/// settings page to call the API from a script. It lasts `PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS`
/// and has no refresh token. Each scope must be a registered one, or [`ALL_SCOPES`]; without
/// any, it gets the default scopes.
///
/// ```ignore
/// let token = passport::create_token(user.id, "Deploy script", ["orders"]).await?;
/// // Show token.plain_text once.
/// ```
///
/// # Errors
///
/// Fails for a scope that doesn't exist, before `passport:client --personal` has made the
/// personal access client, and when the signing key or the database does.
pub async fn create_token(
    user_id: i64,
    name: impl Into<String>,
    scopes: impl IntoIterator<Item = impl Into<String>>,
) -> laravel::Result<NewToken> {
    let settings = config();
    let mut scopes: Vec<String> = scopes.into_iter().map(Into::into).collect();
    if let Some(unknown) = scopes
        .iter()
        .find(|scope| *scope != ALL_SCOPES && settings.scope(scope).is_none())
    {
        return Err(laravel::Error::msg(format!("The scope \"{unknown}\" doesn't exist.")));
    }
    if scopes.is_empty() {
        scopes.clone_from(&settings.default_scopes);
    }
    let client = personal_access_client().await?.ok_or_else(|| {
        laravel::Error::msg("There's no personal access client. Run `laravel passport:client --personal`.")
    })?;

    let keys = laravel::resolve::<Keys>().await?;
    let grant = Grant {
        name: Some(name.into()),
        lifetime: Some(settings.personal_access_token_lifetime),
        ..Grant::new(&client, Some(user_id), scopes)
    };
    let issued = issue(&keys, grant).await?;
    Ok(NewToken {
        plain_text: issued.access_token,
        token: issued.record,
    })
}

/// The newest personal access client, if there is one.
///
/// # Errors
///
/// Fails when the database does.
pub async fn personal_access_client() -> laravel::Result<Option<Client>> {
    Ok(personal_access_clients()
        .await?
        .into_iter()
        .filter(|client| !client.revoked)
        .max_by_key(|client| client.created_at))
}

/// `user_id`'s live personal access tokens, newest first, for a settings page that lists and
/// revokes them.
///
/// # Errors
///
/// Fails when the database does.
pub async fn tokens(user_id: i64) -> laravel::Result<Vec<AccessToken>> {
    let clients = personal_client_ids().await?;
    AccessToken::query()
        .filter(
            AccessToken::user_id.eq(user_id)
                & AccessToken::client_id.is_in(&clients)
                & AccessToken::revoked.eq(false)
                & AccessToken::expires_at.is_future(),
        )
        .latest(AccessToken::created_at)
        .get()
        .await
}

/// Revoke `user_id`'s personal access token `id`, reporting whether there was a live one.
///
/// # Errors
///
/// Fails when the database does.
pub async fn revoke_token(user_id: i64, id: &str) -> laravel::Result<bool> {
    let clients = personal_client_ids().await?;
    let revoked = crate::events::revoke_tokens(
        AccessToken::query()
            .filter(AccessToken::id.eq(id) & AccessToken::user_id.eq(user_id) & AccessToken::client_id.is_in(&clients)),
    )
    .await?;
    Ok(revoked > 0)
}

async fn personal_access_clients() -> laravel::Result<Vec<Client>> {
    // `grant_types` is JSON in a text column, as in Laravel Passport: narrow by its text, then
    // check each client's list.
    Ok(Client::query()
        .filter(Client::grant_types.expr().like(format!("%\"{PERSONAL_ACCESS}\"%")))
        .get()
        .await?
        .into_iter()
        .filter(|client| client.has_grant_type(PERSONAL_ACCESS))
        .collect())
}

async fn personal_client_ids() -> laravel::Result<Vec<laravel::str::Uuid>> {
    Ok(personal_access_clients()
        .await?
        .into_iter()
        .map(|client| client.id)
        .collect())
}
