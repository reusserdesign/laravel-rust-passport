//! The authorization codes and refresh tokens clients hold: JSON payloads that name a record and
//! carry what the token request checks, encrypted with the application's key, as
//! league/oauth2-server makes them for Laravel Passport. A PHP application on the same `APP_KEY`
//! reads ours, and this package reads its.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::de::{DeserializeOwned, Deserializer};
use serde::{Deserialize, Serialize};

/// What an authorization code holds.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct AuthCodePayload {
    pub client_id: String,
    /// The redirect URI the authorization request named, which the token request must repeat.
    pub redirect_uri: Option<String>,
    pub auth_code_id: String,
    pub scopes: Vec<String>,
    #[serde(deserialize_with = "user_id")]
    pub user_id: Option<String>,
    pub expire_time: i64,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    /// The resource the tokens are for (RFC 8707), which this package adds. PHP ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// What [extensions](crate::extension::Extension) carry in the code, such as OpenID Connect's
    /// `nonce`, and any other field a PHP application wrote, kept as they are.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// What a refresh token holds.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct RefreshTokenPayload {
    pub client_id: String,
    pub refresh_token_id: String,
    pub access_token_id: String,
    pub scopes: Vec<String>,
    #[serde(deserialize_with = "user_id")]
    pub user_id: Option<String>,
    pub expire_time: i64,
}

/// `payload` encrypted for a client to hold.
pub(crate) fn seal(payload: &impl Serialize) -> laravel::Result<String> {
    let json = serde_json::to_vec(payload)?;
    Ok(crate::crypt::encrypt(&json, &key()?))
}

/// The payload a client presented, if this application's key encrypted it.
pub(crate) fn open<T: DeserializeOwned>(sealed: &str) -> laravel::Result<Option<T>> {
    let key = key()?;
    Ok(crate::crypt::decrypt(sealed, &key).and_then(|json| serde_json::from_slice(&json).ok()))
}

/// The application's key as Laravel's encrypter holds it: `APP_KEY`, decoded when it starts
/// with `base64:`. League's encryption uses it as a password.
fn key() -> laravel::Result<Vec<u8>> {
    let key = laravel::config()
        .app
        .key
        .clone()
        .filter(|key| !key.is_empty())
        .ok_or_else(|| laravel::Error::msg("Passport needs APP_KEY to encrypt codes and refresh tokens."))?;
    match key.strip_prefix("base64:") {
        Some(encoded) => STANDARD
            .decode(encoded)
            .map_err(|_| laravel::Error::msg("APP_KEY isn't valid base64.")),
        None => Ok(key.into_bytes()),
    }
}

/// A user ID as a string, whether PHP wrote it as a number or a string.
fn user_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Id {
        Text(String),
        Number(i64),
    }
    Ok(Option::<Id>::deserialize(deserializer)?.map(|id| match id {
        Id::Text(text) => text,
        Id::Number(number) => number.to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_ids_read_as_numbers_or_strings() {
        let payload = |user_id: &str| {
            format!(
                r#"{{"client_id":"c","refresh_token_id":"r","access_token_id":"a","scopes":["s"],"user_id":{user_id},"expire_time":1}}"#
            )
        };
        let read = |json: String| serde_json::from_str::<RefreshTokenPayload>(&json).unwrap().user_id;

        assert_eq!(read(payload("\"7\"")).as_deref(), Some("7"));
        assert_eq!(read(payload("7")).as_deref(), Some("7"));
        assert_eq!(read(payload("null")), None);
    }

    #[test]
    fn codes_keep_fields_they_dont_know() {
        let json = r#"{"client_id":"c","redirect_uri":null,"auth_code_id":"a","scopes":[],"user_id":"1","expire_time":1,"code_challenge":null,"code_challenge_method":null,"nonce":"n"}"#;
        let payload: AuthCodePayload = serde_json::from_str(json).unwrap();

        assert_eq!(payload.extra["nonce"], "n");
        assert_eq!(serde_json::to_value(&payload).unwrap()["nonce"], "n");
    }
}
