//! The `passport:install`, `passport:keys`, `passport:client`, `passport:purge`, and
//! `passport:prune-clients` commands.

use laravel::console::{Console, clap};
use laravel::model::update;
use laravel::time::{SignedDuration, Timestamp};

use crate::clients;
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

        write_keys(&storage).await?;
        console.success("Passport's keys are ready. Keep them out of git, and the same on every server.");
        Ok(0)
    }
}

/// Make a key pair and write it to the key files under `storage`.
async fn write_keys(storage: &std::path::Path) -> laravel::Result<()> {
    let (private_pem, public_pem) = laravel::task::spawn_blocking(|| Keys::generate().to_pem()).await??;
    std::fs::create_dir_all(storage)?;
    let private = storage.join(PRIVATE_KEY_FILE);
    std::fs::write(&private, private_pem)?;
    std::fs::write(storage.join(PUBLIC_KEY_FILE), public_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Ready Passport in one step: create the signing keys, unless they exist or come from the
/// environment, and the personal access client, unless there is one. Run the migrations first.
#[derive(clap::Parser)]
#[command(name = "passport:install")]
pub struct Install;

#[laravel::console::command]
impl Install {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let storage = laravel::config().app.storage_path("");
        if crate::config::config().private_key.is_some() {
            console.info("The signing key comes from PASSPORT_PRIVATE_KEY.");
        } else if storage.join(PRIVATE_KEY_FILE).exists() || storage.join(PUBLIC_KEY_FILE).exists() {
            console.info("The signing keys already exist.");
        } else {
            write_keys(&storage).await?;
            console.success("Created the signing keys. Keep them out of git, and the same on every server.");
        }

        if crate::personal_access_client().await?.is_some() {
            console.info("The personal access client already exists.");
        } else {
            crate::clients::create_personal_access_client("Personal Access Client").await?;
            console.success("Created the personal access client.");
        }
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
    /// A client for the password grant, which works only with `PASSPORT_PASSWORD_GRANT` on.
    #[arg(long, conflicts_with_all = ["client_credentials", "personal", "device", "redirect_uris"])]
    password: bool,
    /// A public client for the implicit grant, which works only with `PASSPORT_IMPLICIT_GRANT`
    /// on.
    #[arg(long, conflicts_with_all = ["client_credentials", "personal", "device", "password", "public"])]
    implicit: bool,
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
        let signs_users_in = !self.personal && !self.device && !self.client_credentials && !self.password;
        if signs_users_in && self.redirect_uris.is_empty() {
            console.error("A client that signs users in needs at least one --redirect-uri.");
            return Ok(1);
        }
        if self.client_credentials && self.public {
            console.error("A client credentials client must keep a secret, so it can't be --public.");
            return Ok(1);
        }

        let new = if self.personal {
            clients::create_personal_access_client(name).await?
        } else if self.device {
            clients::create_device_client(name, !self.public).await?
        } else if self.client_credentials {
            clients::create_client_credentials_client(name).await?
        } else if self.password {
            clients::create_password_client(name, !self.public).await?
        } else if self.implicit {
            clients::create_implicit_client(name, self.redirect_uris, self.user).await?
        } else {
            clients::create_authorization_code_client(name, self.redirect_uris, !self.public, self.user).await?
        };
        let mut client = new.client;
        if self.skip_consent || (self.user.is_some() && client.owner_id.is_none()) {
            let owner_type = self.user.map(|_| crate::config::config().owner_type);
            let owner_id = self.user;
            update!(client {
                skips_consent: self.skip_consent,
                owner_type: owner_type,
                owner_id: owner_id,
            })
            .await?;
        }
        let secret = new.plain_secret;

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
    /// Keep records that expired or were revoked within this many hours, in place of --days.
    #[arg(long)]
    hours: Option<i64>,
    /// Only delete revoked tokens.
    #[arg(long)]
    revoked: bool,
    /// Only delete expired codes and tokens.
    #[arg(long)]
    expired: bool,
}

#[laravel::console::command]
impl Purge {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let hours = self.hours.filter(|hours| *hours > 0).unwrap_or(self.days.max(0) * 24);
        // Without either flag, both kinds go.
        let kinds = Purgeable {
            revoked: self.revoked || !self.expired,
            expired: self.expired || !self.revoked,
        };
        let (codes, tokens, refresh_tokens) = purge(hours_ago(hours), kinds).await?;
        console.success(format!(
            "Deleted {codes} authorization codes, {tokens} access tokens, and {refresh_tokens} refresh tokens."
        ));
        Ok(0)
    }
}

/// Which records `passport:purge` deletes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Purgeable {
    pub revoked: bool,
    pub expired: bool,
}

pub(crate) async fn purge(cutoff: Timestamp, kinds: Purgeable) -> laravel::Result<(u64, u64, u64)> {
    let codes = if kinds.expired {
        AuthCode::query()
            .filter(AuthCode::expires_at.lt(cutoff))
            .delete()
            .await?
            + DeviceCode::query()
                .filter(DeviceCode::expires_at.lt(cutoff))
                .delete()
                .await?
    } else {
        0
    };

    // An access token stays while a refresh token can still replace it.
    let refreshable = RefreshToken::query()
        .filter(RefreshToken::revoked.eq(false) & RefreshToken::expires_at.is_future())
        .select_column(RefreshToken::access_token_id);
    let expired = AccessToken::expires_at.lt(cutoff);
    let revoked = AccessToken::revoked.eq(true) & AccessToken::updated_at.lt(cutoff);
    let stale = match (kinds.revoked, kinds.expired) {
        (true, true) => expired | revoked,
        (true, false) => revoked,
        _ => expired,
    };
    let tokens = AccessToken::query()
        .filter(AccessToken::id.is_not_in(refreshable) & stale)
        .delete()
        .await?;

    // Refresh tokens whose access token is gone always go: nothing can use them.
    let remaining = AccessToken::query().select_column(AccessToken::id);
    let orphaned = RefreshToken::access_token_id.is_not_in(remaining);
    let refresh_tokens = RefreshToken::query()
        .filter(if kinds.expired {
            RefreshToken::expires_at.lt(cutoff) | orphaned
        } else {
            orphaned
        })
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
    hours_ago(days.max(0) * 24)
}

fn hours_ago(hours: i64) -> Timestamp {
    now()
        .checked_sub(SignedDuration::from_hours(hours.max(0)))
        .unwrap_or(Timestamp::MIN)
}
