//! The OAuth tables: clients, authorization codes, device codes, access tokens, and refresh
//! tokens. They're Laravel Passport's tables and columns, so an application can share its
//! database with a PHP one, plus a few nullable columns this package adds.

use std::ops::{Deref, DerefMut};

use laravel::db::{AnyRow, Decode, Value};
use laravel::model::model;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// An application that may ask users for access, or get tokens for itself.
#[model(table = "oauth_clients")]
pub struct Client {
    pub id: Uuid,
    /// The morph type of the client's owner, such as `App\Models\User`, if a user created it.
    pub owner_type: Option<String>,
    /// The ID of the client's owner.
    pub owner_id: Option<i64>,
    pub name: String,
    /// The secret's hash. Public clients, such as native apps and MCP connectors, have none.
    #[serde(skip)]
    pub secret: Option<laravel::hash::PasswordHash>,
    /// The user provider the client's users come from, which Laravel Passport keeps for apps with
    /// several. This package has one user type, so it only carries the value along.
    pub provider: Option<String>,
    pub redirect_uris: JsonText<Vec<String>>,
    pub grant_types: JsonText<Vec<String>>,
    /// Whether users approve this client without a consent screen, for the application's own
    /// first-party clients. A dynamically registered client always shows consent.
    #[default]
    pub skips_consent: bool,
    /// Whether the client registered itself through `POST /oauth/register`.
    #[default]
    pub registered: bool,
    pub logo_uri: Option<String>,
    pub client_uri: Option<String>,
    pub revoked: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Client {
    /// Whether the user `user_id` of the application's user type owns the client.
    #[must_use]
    pub fn owned_by(&self, user_id: i64) -> bool {
        self.owner_id == Some(user_id)
            && self.owner_type.as_deref() == Some(crate::config::config().owner_type.as_str())
    }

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

/// A single-use code a user's approval gives the client, to exchange for tokens. The code the
/// client holds is an encrypted payload naming this record, as league/oauth2-server makes it,
/// which also carries the redirect URI and the PKCE challenge.
#[model(table = "oauth_auth_codes")]
pub struct AuthCode {
    pub id: String,
    pub user_id: i64,
    pub client_id: Uuid,
    pub scopes: JsonText<Vec<String>>,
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
    pub scopes: JsonText<Vec<String>>,
    /// The resource the token is for, its JWT `aud`. Without one, the audience is the client.
    pub resource: Option<String>,
    pub revoked: bool,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
}

/// A refresh token's record, for the access token it can replace. The token the client holds is
/// an encrypted payload naming this record, as league/oauth2-server makes it.
#[model(table = "oauth_refresh_tokens")]
pub struct RefreshToken {
    pub id: String,
    pub access_token_id: String,
    pub revoked: bool,
    pub expires_at: Timestamp,
}

/// A device's pending authorization, in the device authorization grant
/// ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628)).
#[model(table = "oauth_device_codes")]
pub struct DeviceCode {
    /// The device code the device polls with, as Laravel Passport keeps it.
    pub id: String,
    /// The user who approved the device, once one has.
    pub user_id: Option<i64>,
    pub client_id: Uuid,
    /// What the user types in: eight letters, kept without the dash shown between its halves.
    pub user_code: String,
    pub scopes: JsonText<Vec<String>>,
    /// Set when the user denies the device, or once it has its tokens.
    pub revoked: bool,
    pub user_approved_at: Option<Timestamp>,
    pub last_polled_at: Option<Timestamp>,
    pub expires_at: Timestamp,
}

/// JSON kept in a `text` column, as Laravel Passport keeps scopes, redirect URIs, and grant
/// types. It reads and writes the same on every database, where a JSON column type wouldn't.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JsonText<T>(pub T);

impl<T> Deref for JsonText<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> DerefMut for JsonText<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: DeserializeOwned> Decode for JsonText<T> {
    fn decode(row: &AnyRow, index: usize) -> laravel::Result<Self> {
        let text = String::decode(row, index)?;
        Ok(Self(serde_json::from_str(&text)?))
    }
}

impl<T> laravel::db::Nullable for JsonText<T> {
    fn null() -> Value<'static> {
        Value::Text(None)
    }
}

impl<T: Serialize> JsonText<T> {
    fn text(&self) -> Value<'static> {
        let text: String = serde_json::to_string(&self.0).unwrap_or_else(|_| "null".to_owned());
        Value::Text(Some(std::borrow::Cow::Owned(text)))
    }
}

impl<T: Serialize> From<JsonText<T>> for Value<'_> {
    fn from(value: JsonText<T>) -> Self {
        value.text()
    }
}

impl<T: Serialize> From<&JsonText<T>> for Value<'_> {
    fn from(value: &JsonText<T>) -> Self {
        value.text()
    }
}

impl<T: Serialize> From<&&JsonText<T>> for Value<'_> {
    fn from(value: &&JsonText<T>) -> Self {
        value.text()
    }
}
