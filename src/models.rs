//! The OAuth tables: clients, authorization codes, device codes, access tokens, and refresh
//! tokens.

use laravel::db::Json;
use laravel::model::model;
use laravel::str::Uuid;
use laravel::time::Timestamp;

/// An application that may ask users for access, or get tokens for itself.
#[model(table = "oauth_clients")]
pub struct Client {
    pub id: Uuid,
    /// The user who owns the client, if a user created it.
    pub user_id: Option<i64>,
    pub name: String,
    /// The secret's hash. Public clients, such as native apps and MCP connectors, have none.
    #[serde(skip)]
    pub secret: Option<laravel::hash::PasswordHash>,
    pub redirect_uris: Json<Vec<String>>,
    pub grant_types: Json<Vec<String>>,
    /// Whether users approve this client without a consent screen, for the application's own
    /// first-party clients. A dynamically registered client always shows consent.
    #[default]
    pub skips_consent: bool,
    /// Whether the client registered itself through `POST /oauth/register`.
    #[default]
    pub registered: bool,
    pub logo_uri: Option<String>,
    pub client_uri: Option<String>,
    #[default]
    pub revoked: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Client {
    /// Find a client that hasn't been revoked.
    pub async fn find_active(id: &str) -> laravel::Result<Option<Self>> {
        let Ok(id) = id.parse::<Uuid>() else {
            return Ok(None);
        };
        Ok(Self::find(id).await?.filter(|client| !client.revoked))
    }

    /// Whether the client keeps a secret, and so must authenticate at the token endpoint.
    #[must_use]
    pub const fn confidential(&self) -> bool {
        self.secret.is_some()
    }

    #[must_use]
    pub fn has_grant_type(&self, grant: &str) -> bool {
        self.grant_types.iter().any(|allowed| allowed == grant)
    }

    /// Whether users go straight through without a consent screen.
    #[must_use]
    pub fn skips_authorization(&self) -> bool {
        self.skips_consent && !self.registered && self.identifiable()
    }

    /// Whether only the client itself can receive its codes: it keeps a secret, or each of its
    /// redirect URIs is `https` on a real host. A public client redirecting to a loopback address
    /// or a custom scheme could be any app on the user's machine, so it always shows consent
    /// ([RFC 8252 §8.6](https://datatracker.ietf.org/doc/html/rfc8252#section-8.6)).
    #[must_use]
    pub fn identifiable(&self) -> bool {
        self.confidential()
            || self.redirect_uris.iter().all(|uri| {
                url::Url::parse(uri).is_ok_and(|url| {
                    url.scheme() == "https"
                        && !matches!(url.host_str(), None | Some("" | "localhost" | "127.0.0.1" | "[::1]"))
                })
            })
    }
}

/// A single-use code a user's approval gives the client, to exchange for tokens.
#[model(table = "oauth_auth_codes")]
pub struct AuthCode {
    /// The SHA-256 hash of the code the client holds.
    pub id: String,
    pub user_id: i64,
    pub client_id: Uuid,
    pub scopes: Json<Vec<String>>,
    /// The redirect URI the authorization request named, which the token request must repeat.
    pub redirect_uri: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// The resource the tokens are for, such as an MCP server's URL, which becomes their audience.
    pub resource: Option<String>,
    #[default]
    pub revoked: bool,
    pub expires_at: Timestamp,
}

/// An access token's record. The token itself is a JWT whose `jti` is this record's ID.
#[model(table = "oauth_access_tokens")]
pub struct AccessToken {
    pub id: String,
    /// The user the token acts for, or `None` for a client credentials token.
    pub user_id: Option<i64>,
    pub client_id: Uuid,
    pub name: Option<String>,
    pub scopes: Json<Vec<String>>,
    /// The resource the token is for, its JWT `aud`. Without one, the audience is the client.
    pub resource: Option<String>,
    #[default]
    pub revoked: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
}

/// A refresh token's record, for the access token it can replace.
#[model(table = "oauth_refresh_tokens")]
pub struct RefreshToken {
    /// The SHA-256 hash of the token the client holds.
    pub id: String,
    pub access_token_id: String,
    #[default]
    pub revoked: bool,
    pub expires_at: Timestamp,
}

/// A device's pending authorization, in the device authorization grant
/// ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628)).
#[model(table = "oauth_device_codes")]
pub struct DeviceCode {
    /// The SHA-256 hash of the device code the device polls with.
    pub id: String,
    /// The user who approved the device, once one has.
    pub user_id: Option<i64>,
    pub client_id: Uuid,
    /// What the user types in: eight letters, kept without the dash shown between its halves.
    pub user_code: String,
    pub scopes: Json<Vec<String>>,
    /// Set when the user denies the device, or once it has its tokens.
    #[default]
    pub revoked: bool,
    pub user_approved_at: Option<Timestamp>,
    pub last_polled_at: Option<Timestamp>,
    pub expires_at: Timestamp,
}
