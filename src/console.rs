//! The `passport:keys`, `passport:client`, `passport:purge`, and `passport:prune-clients` commands.

use laravel::console::{Console, clap};
use laravel::db::Json;
use laravel::model::create;
use laravel::time::{SignedDuration, Timestamp};

use crate::keys::{Keys, PRIVATE_KEY_FILE, PUBLIC_KEY_FILE};
use crate::models::{AccessToken, AuthCode, Client, DeviceCode, RefreshToken};
use crate::tokens::now;

/// Create the RSA keys that sign access tokens, in `storage/oauth-private.key` and
/// `storage/oauth-public.key`.
#[derive(clap::Parser)]
#[command(name = "passport:keys")]
pub struct MakeKeys {
    /// Replace keys that already exist. Every token they signed stops working.
    #[arg(long)]
    force: bool,
}

#[laravel::console::command]
impl MakeKeys {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let storage = laravel::config().app.storage_path("");
        let private = storage.join(PRIVATE_KEY_FILE);
        let public = storage.join(PUBLIC_KEY_FILE);
        if !self.force && (private.exists() || public.exists()) {
            console.error("Passport's keys already exist. Use --force to replace them, which ends every grant.");
            return Ok(1);
        }

        let (private_pem, public_pem) = laravel::task::spawn_blocking(|| Keys::generate().to_pem()).await??;
        std::fs::create_dir_all(&storage)?;
        std::fs::write(&private, private_pem)?;
        std::fs::write(&public, public_pem)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600))?;
        }

        console.success("Passport's keys are ready. Keep them out of git, and the same on every server.");
        Ok(0)
    }
}

/// Create an OAuth client, such as a first-party app or a service that gets tokens for itself.
#[derive(clap::Parser)]
#[command(name = "passport:client")]
pub struct MakeClient {
    /// The client's name, which the consent screen shows.
    #[arg(long)]
    name: Option<String>,
    /// A URI the client may redirect users back to. Repeat it for several.
    #[arg(long = "redirect-uri")]
    redirect_uris: Vec<String>,
    /// A public client, such as a native or single-page app, which keeps no secret and must use
    /// PKCE.
    #[arg(long)]
    public: bool,
    /// A client that gets tokens for itself with the client credentials grant, not for users.
    #[arg(long)]
    client_credentials: bool,
    /// The client personal access tokens belong to.
    #[arg(long, conflicts_with_all = ["client_credentials", "redirect_uris"])]
    personal: bool,
    /// A client for devices without a browser, such as a TV or a CLI, that use the device
    /// authorization grant.
    #[arg(long, conflicts_with_all = ["client_credentials", "personal", "redirect_uris"])]
    device: bool,
    /// Approve users' requests without a consent screen, for the application's own clients.
    #[arg(long)]
    skip_consent: bool,
    /// The ID of the user who owns the client.
    #[arg(long)]
    user: Option<i64>,
}

#[laravel::console::command]
impl MakeClient {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let name = match (self.name.filter(|name| !name.trim().is_empty()), self.personal) {
            (Some(name), _) => name,
            (None, true) => "Personal Access Client".to_owned(),
            (None, false) => {
                console.error("A client needs a --name.");
                return Ok(1);
            }
        };
        let grant_types: Vec<String> = if self.personal {
            vec![crate::PERSONAL_ACCESS.into()]
        } else if self.device {
            vec![crate::DEVICE_CODE.into(), "refresh_token".into()]
        } else if self.client_credentials {
            vec!["client_credentials".into()]
        } else {
            vec!["authorization_code".into(), "refresh_token".into()]
        };
        if !self.personal && !self.device && !self.client_credentials && self.redirect_uris.is_empty() {
            console.error("A client that signs users in needs at least one --redirect-uri.");
            return Ok(1);
        }
        if self.client_credentials && self.public {
            console.error("A client credentials client must keep a secret, so it can't be --public.");
            return Ok(1);
        }

        // The personal access client authenticates nowhere, so it keeps no secret.
        let secret = (!self.public && !self.personal).then(crate::tokens::secret);
        let hash = match &secret {
            Some(secret) => Some(laravel::hash::make(secret).await?),
            None => None,
        };
        let client = create!(Client {
            user_id: self.user,
            name: name,
            secret: hash,
            redirect_uris: Json(self.redirect_uris),
            grant_types: Json(grant_types),
            skips_consent: self.skip_consent,
        })
        .await?;

        console.success("Client created.");
        console.note("Client ID", client.id.to_string());
        if let Some(secret) = secret {
            console.note("Client secret", &secret);
            console.warn("Store the secret now. Only its hash is kept, so it can't be shown again.");
        }
        Ok(0)
    }
}

/// Delete expired and revoked authorization codes and tokens.
#[derive(clap::Parser)]
#[command(name = "passport:purge")]
pub struct Purge {
    /// Keep records that expired or were revoked within this many days.
    #[arg(long, default_value_t = 7)]
    days: i64,
}

#[laravel::console::command]
impl Purge {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let (codes, tokens, refresh_tokens) = purge(self.days).await?;
        console.success(format!(
            "Deleted {codes} authorization codes, {tokens} access tokens, and {refresh_tokens} refresh tokens."
        ));
        Ok(0)
    }
}

pub(crate) async fn purge(days: i64) -> laravel::Result<(u64, u64, u64)> {
    let cutoff = before(days);
    let codes = AuthCode::query()
        .filter(AuthCode::expires_at.lt(cutoff))
        .delete()
        .await?
        + DeviceCode::query()
            .filter(DeviceCode::expires_at.lt(cutoff))
            .delete()
            .await?;

    // An access token stays while a refresh token can still replace it.
    let refreshable = RefreshToken::query()
        .filter(RefreshToken::revoked.eq(false) & RefreshToken::expires_at.is_future())
        .select_column(RefreshToken::access_token_id);
    let tokens = AccessToken::query()
        .filter(
            AccessToken::id.is_not_in(refreshable)
                & (AccessToken::expires_at.lt(cutoff)
                    | (AccessToken::revoked.eq(true) & AccessToken::updated_at.lt(cutoff))),
        )
        .delete()
        .await?;

    let remaining = AccessToken::query().select_column(AccessToken::id);
    let refresh_tokens = RefreshToken::query()
        .filter(RefreshToken::expires_at.lt(cutoff) | RefreshToken::access_token_id.is_not_in(remaining))
        .delete()
        .await?;
    Ok((codes, tokens, refresh_tokens))
}

/// Delete dynamically registered clients that hold no live token. Every connection attempt
/// registers a client, retries included, and nobody owns them.
#[derive(clap::Parser)]
#[command(name = "passport:prune-clients")]
pub struct PruneClients {
    /// Keep clients registered within this many days, which may be mid-handshake.
    #[arg(long, default_value_t = 7)]
    days: i64,
    /// Delete them. Without it, the command only lists them.
    #[arg(long)]
    force: bool,
}

#[laravel::console::command]
impl PruneClients {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let stale = stale_clients(self.days).await?;
        if stale.is_empty() {
            console.info(format!(
                "No registered clients older than {} days are without a live token.",
                self.days
            ));
            return Ok(0);
        }
        console.table(
            ["Client", "Name", "Registered"],
            stale.iter().map(|client| {
                [
                    client.id.to_string(),
                    client.name.clone(),
                    client.created_at.to_string(),
                ]
            }),
        );
        if !self.force {
            console.warn(format!(
                "{} clients would be deleted. Run again with --force.",
                stale.len()
            ));
            return Ok(0);
        }
        let count = stale.len();
        for client in stale {
            delete_client(client).await?;
        }
        console.success(format!("Deleted {count} clients."));
        Ok(0)
    }
}

pub(crate) async fn stale_clients(days: i64) -> laravel::Result<Vec<Client>> {
    let refreshable = RefreshToken::query()
        .filter(RefreshToken::revoked.eq(false) & RefreshToken::expires_at.is_future())
        .select_column(RefreshToken::access_token_id);
    let live = AccessToken::query()
        .filter(
            AccessToken::revoked.eq(false) & (AccessToken::expires_at.is_future() | AccessToken::id.is_in(refreshable)),
        )
        .select_column(AccessToken::client_id);
    Client::query()
        .filter(Client::registered.eq(true) & Client::created_at.lt(before(days)) & Client::id.is_not_in(live))
        .get()
        .await
}

async fn delete_client(client: Client) -> laravel::Result<()> {
    let tokens = AccessToken::query()
        .filter(AccessToken::client_id.eq(client.id))
        .select_column(AccessToken::id);
    RefreshToken::query()
        .filter(RefreshToken::access_token_id.is_in(tokens))
        .delete()
        .await?;
    AccessToken::query()
        .filter(AccessToken::client_id.eq(client.id))
        .delete()
        .await?;
    AuthCode::query()
        .filter(AuthCode::client_id.eq(client.id))
        .delete()
        .await?;
    DeviceCode::query()
        .filter(DeviceCode::client_id.eq(client.id))
        .delete()
        .await?;
    client.delete().await?;
    Ok(())
}

fn before(days: i64) -> Timestamp {
    now()
        .checked_sub(SignedDuration::from_hours(days.max(0) * 24))
        .unwrap_or(Timestamp::MIN)
}
