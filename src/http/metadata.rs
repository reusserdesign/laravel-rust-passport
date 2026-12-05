//! Discovery: the authorization server metadata
//! ([RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414)) that tells clients where each
//! endpoint is, and the key set that lets resource servers check tokens themselves.

use laravel::container::Inject;
use laravel::http::Json;
use serde_json::{Value, json};

use crate::config::config;
use crate::keys::Keys;
use crate::tokens::issuer;

/// The authorization server metadata.
#[must_use]
pub fn authorization_server_metadata() -> Value {
    let settings = config();
    let url = |path: &str| laravel::url::to(path);

    let mut metadata = json!({
        "issuer": issuer(),
        "authorization_endpoint": url("/oauth/authorize"),
        "token_endpoint": url("/oauth/token"),
        "revocation_endpoint": url("/oauth/revoke"),
        "jwks_uri": url("/.well-known/jwks.json"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "device_authorization_endpoint": url("/oauth/device/code"),
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials", super::device::DEVICE_CODE],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_basic", "client_secret_post"],
        "scopes_supported": settings.scopes.iter().map(|scope| scope.id.as_str()).collect::<Vec<_>>(),
    });
    if settings.password_grant
        && let Some(grants) = metadata["grant_types_supported"].as_array_mut()
    {
        grants.push(json!(crate::clients::PASSWORD));
    }
    if settings.implicit_grant {
        for (field, value) in [
            ("response_types_supported", "token"),
            ("response_modes_supported", "fragment"),
            ("grant_types_supported", crate::clients::IMPLICIT),
        ] {
            if let Some(values) = metadata[field].as_array_mut() {
                values.push(json!(value));
            }
        }
    }
    if settings.registration.enabled {
        metadata["registration_endpoint"] = json!(url("/oauth/register"));
    }
    metadata
}

/// `GET /.well-known/oauth-authorization-server`, and with any path after it.
pub async fn show() -> Json<Value> {
    Json(authorization_server_metadata())
}

/// `GET /.well-known/jwks.json`
pub async fn jwks(keys: Inject<Keys>) -> Json<Value> {
    Json(keys.jwks())
}
