//! Managing clients in code, as Laravel Passport's `ClientRepository` does: make one for each
//! grant, change it, give it a new secret, and revoke it.
//!
//! ```ignore
//! let new = passport::clients::create_authorization_code_client(
//!     "Mobile app",
//!     vec!["com.example.app://callback".into()],
//!     false,
//!     Some(user.id),
//! )
//! .await?;
//! // new.plain_secret is None: a public client keeps no secret.
//! ```

use laravel::model::{create, update};
use laravel::str::Uuid;
use serde::Serialize;

use crate::events::revoke_tokens;
use crate::models::{AccessToken, Client, JsonText};

/// The grant type of clients that sign users in with their username and password.
pub const PASSWORD: &str = "password";

/// The grant type of clients that get tokens straight from the authorization endpoint.
pub const IMPLICIT: &str = "implicit";

/// A client just made, or given a new secret.
#[derive(Debug, Serialize)]
pub struct NewClient {
    pub client: Client,
    /// The secret itself, to show once: only its hash is kept. `None` for a public client.
    pub plain_secret: Option<String>,
}

/// Make a client that signs users in with the authorization code grant, and refreshes their
/// tokens. A `confidential` one keeps a secret; a public one, such as a native or single-page
/// app, must use PKCE.
///
/// # Errors
///
/// Fails when the database or hashing does.
pub async fn create_authorization_code_client(
    name: impl Into<String>,
    redirect_uris: Vec<String>,
    confidential: bool,
    user_id: Option<i64>,
) -> laravel::Result<NewClient> {
    let grants = ["authorization_code", "refresh_token"];
    make(name.into(), redirect_uris, &grants, confidential, user_id).await
}

/// Make a client that gets tokens for itself with the client credentials grant. It always keeps
/// a secret.
///
/// # Errors
///
/// Fails when the database or hashing does.
pub async fn create_client_credentials_client(name: impl Into<String>) -> laravel::Result<NewClient> {
    make(name.into(), Vec::new(), &["client_credentials"], true, None).await
}

/// Make a client for the password grant, which only works while
/// [`PassportConfig::password_grant`](crate::PassportConfig::password_grant) is on.
///
/// # Errors
///
/// Fails when the database or hashing does.
pub async fn create_password_client(name: impl Into<String>, confidential: bool) -> laravel::Result<NewClient> {
    make(
        name.into(),
        Vec::new(),
        &[PASSWORD, "refresh_token"],
        confidential,
        None,
    )
    .await
}

/// Make a public client for the implicit grant, which only works while
/// [`PassportConfig::implicit_grant`](crate::PassportConfig::implicit_grant) is on.
///
/// # Errors
///
/// Fails when the database does.
pub async fn create_implicit_client(
    name: impl Into<String>,
    redirect_uris: Vec<String>,
    user_id: Option<i64>,
) -> laravel::Result<NewClient> {
    make(name.into(), redirect_uris, &[IMPLICIT], false, user_id).await
}

/// Make a client for devices without a browser, which use the device authorization grant.
///
/// # Errors
///
/// Fails when the database or hashing does.
pub async fn create_device_client(name: impl Into<String>, confidential: bool) -> laravel::Result<NewClient> {
    let grants = [crate::DEVICE_CODE, "refresh_token"];
    make(name.into(), Vec::new(), &grants, confidential, None).await
}

/// Make the client personal access tokens belong to. It authenticates nowhere, so it keeps no
/// secret.
///
/// # Errors
///
/// Fails when the database does.
pub async fn create_personal_access_client(name: impl Into<String>) -> laravel::Result<NewClient> {
    make(name.into(), Vec::new(), &[crate::PERSONAL_ACCESS], false, None).await
}

async fn make(
    name: String,
    redirect_uris: Vec<String>,
    grants: &[&str],
    confidential: bool,
    user_id: Option<i64>,
) -> laravel::Result<NewClient> {
    let plain_secret = confidential.then(crate::tokens::secret);
    let secret = match &plain_secret {
        Some(secret) => Some(laravel::hash::make(secret).await?),
        None => None,
    };
    let client = create!(Client {
        owner_type: user_id.map(|_| crate::config::config().owner_type),
        owner_id: user_id,
        name: name,
        secret: secret,
        redirect_uris: JsonText(redirect_uris),
        grant_types: JsonText(grants.iter().map(|grant| (*grant).to_owned()).collect::<Vec<_>>()),
        revoked: false,
    })
    .await?;
    Ok(NewClient { client, plain_secret })
}

/// `user_id`'s clients that haven't been revoked, newest first.
///
/// # Errors
///
/// Fails when the database does.
pub async fn for_user(user_id: i64) -> laravel::Result<Vec<Client>> {
    Client::query()
        .filter(
            Client::owner_type.eq(crate::config::config().owner_type)
                & Client::owner_id.eq(user_id)
                & Client::revoked.eq(false),
        )
        .latest(Client::created_at)
        .get()
        .await
}

/// `user_id`'s client `id`, if it hasn't been revoked.
///
/// # Errors
///
/// Fails when the database does.
pub async fn find_for_user(id: &str, user_id: i64) -> laravel::Result<Option<Client>> {
    Ok(Client::find_active(id).await?.filter(|client| client.owned_by(user_id)))
}

/// Change a client's name and redirect URIs.
///
/// # Errors
///
/// Fails when the database does.
pub async fn update(client: &Client, name: impl Into<String>, redirect_uris: Vec<String>) -> laravel::Result<Client> {
    let mut client = client.clone();
    update!(client {
        name: name.into(),
        redirect_uris: JsonText(redirect_uris),
    })
    .await?;
    Ok(client)
}

/// Give a client a new secret. The old one stops working at once; tokens it already got keep
/// working.
///
/// # Errors
///
/// Fails when the database or hashing does.
pub async fn regenerate_secret(client: &Client) -> laravel::Result<NewClient> {
    let plain_secret = crate::tokens::secret();
    let secret = laravel::hash::make(&plain_secret).await?;
    let mut client = client.clone();
    update!(client { secret: Some(secret) }).await?;
    Ok(NewClient {
        client,
        plain_secret: Some(plain_secret),
    })
}

/// Revoke a client, and every token it holds, so it loses access at once.
///
/// # Errors
///
/// Fails when the database does.
pub async fn delete(client: &Client) -> laravel::Result<()> {
    revoke(client.id).await
}

pub(crate) async fn revoke(id: Uuid) -> laravel::Result<()> {
    update!(Client::query().filter(Client::id.eq(id)) { revoked: true }).await?;
    revoke_tokens(AccessToken::query().filter(AccessToken::client_id.eq(id))).await?;
    Ok(())
}
