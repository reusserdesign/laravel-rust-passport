//! `POST /oauth/register`: dynamic client registration
//! ([RFC 7591](https://datatracker.ietf.org/doc/html/rfc7591)), which MCP clients such as
//! Claude use to connect without a client ID set up ahead of time.
//!
//! Anyone may register, so the redirect URIs are what keep codes from going to another site:
//! `http` and `https` ones must be on `PASSPORT_REDIRECT_DOMAINS`, and other schemes on
//! `PASSPORT_CUSTOM_SCHEMES`. Registered clients are public, so PKCE binds each code to the client
//! that started the flow, and they always show the consent screen.

use laravel::db::Json as JsonColumn;
use laravel::http::{Json, Request, Response, StatusCode};
use laravel::model::create;
use serde_json::{Value, json};

use crate::config::{RegistrationConfig, config};
use crate::models::Client;

const MAX_REDIRECT_URIS: usize = 10;
const MAX_REDIRECT_URI_LENGTH: usize = 1024;
const MAX_URI_LENGTH: usize = 2048;

#[laravel::input]
pub struct Registration {
    client_name: Option<String>,
    name: Option<String>,
    redirect_uris: Option<Vec<String>>,
    logo_uri: Option<String>,
    client_uri: Option<String>,
}

/// `POST /oauth/register`
pub async fn store(request: Request) -> laravel::Result<Response> {
    let Ok(registration) = request.parse::<Registration>() else {
        return Ok(error(
            "invalid_client_metadata",
            "The client metadata isn't valid JSON of the right shape.",
        ));
    };
    let settings = config();

    let redirect_uris = registration.redirect_uris.unwrap_or_default();
    if redirect_uris.is_empty() || redirect_uris.len() > MAX_REDIRECT_URIS {
        return Ok(error(
            "invalid_redirect_uri",
            "Register between 1 and 10 redirect URIs.",
        ));
    }
    for uri in &redirect_uris {
        if let Err(problem) = check_redirect_uri(uri, &settings.registration) {
            return Ok(error("invalid_redirect_uri", &format!("{uri} {problem}")));
        }
    }

    let name = registration
        .client_name
        .or(registration.name)
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty());
    if name.as_ref().is_some_and(|name| name.chars().count() > 255) {
        return Ok(error(
            "invalid_client_metadata",
            "The client name is longer than 255 characters.",
        ));
    }
    let name = name.unwrap_or_else(|| {
        url::Url::parse(&redirect_uris[0])
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_else(|| "MCP Client".to_owned())
    });
    for uri in [&registration.logo_uri, &registration.client_uri].into_iter().flatten() {
        if !web_url(uri) {
            return Ok(error(
                "invalid_client_metadata",
                "Logo and client URIs must be http or https URLs.",
            ));
        }
    }

    let grant_types = vec!["authorization_code".to_owned(), "refresh_token".to_owned()];
    let client = create!(Client {
        user_id: None::<i64>,
        name: name,
        secret: None::<laravel::hash::PasswordHash>,
        redirect_uris: JsonColumn(redirect_uris),
        grant_types: JsonColumn(grant_types),
        registered: true,
        logo_uri: registration.logo_uri,
        client_uri: registration.client_uri,
    })
    .await?;

    let mut body = json!({
        "client_id": client.id.to_string(),
        "client_id_issued_at": client.created_at.as_second(),
        "client_name": client.name,
        "redirect_uris": client.redirect_uris.0,
        "grant_types": client.grant_types.0,
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    let scopes: Vec<&str> = settings.scopes.iter().map(|scope| scope.id.as_str()).collect();
    if !scopes.is_empty() {
        body["scope"] = Value::from(scopes.join(" "));
    }
    for (field, value) in [("logo_uri", &client.logo_uri), ("client_uri", &client.client_uri)] {
        if let Some(value) = value {
            body[field] = Value::from(value.as_str());
        }
    }
    Ok(Response::new(Json(body)).with_status(StatusCode::CREATED))
}

fn error(error: &str, description: &str) -> Response {
    Response::new(Json(json!({ "error": error, "error_description": description })))
        .with_status(StatusCode::BAD_REQUEST)
}

fn web_url(uri: &str) -> bool {
    uri.len() <= MAX_URI_LENGTH && url::Url::parse(uri).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
}

/// Why a redirect URI can't be registered, if it can't.
pub(crate) fn check_redirect_uri(uri: &str, settings: &RegistrationConfig) -> Result<(), &'static str> {
    if uri.len() > MAX_REDIRECT_URI_LENGTH {
        return Err("is longer than 1,024 characters.");
    }
    let Ok(url) = url::Url::parse(uri) else {
        return Err("is not a valid URL.");
    };
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain credentials.");
    }
    if url.fragment().is_some() {
        return Err("must not contain a fragment.");
    }

    if !matches!(url.scheme(), "http" | "https") {
        let custom = settings.custom_schemes.iter().any(|scheme| scheme == url.scheme());
        return if custom && url.host_str().is_some_and(|host| !host.is_empty()) {
            Ok(())
        } else {
            Err("uses a scheme that isn't allowed.")
        };
    }

    let domains = &settings.redirect_domains;
    if domains.iter().any(|domain| domain == "*") {
        return Ok(());
    }
    let loopback =
        |url: &url::Url| url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if loopback(&url)
        && domains
            .iter()
            .filter_map(|domain| url::Url::parse(domain).ok())
            .any(|domain| loopback(&domain) && domain.host_str() == url.host_str())
    {
        return Ok(());
    }
    // A trailing slash keeps `https://claude.ai` from also allowing `https://claude.ai.evil.com`.
    if domains
        .iter()
        .any(|domain| uri.starts_with(&format!("{}/", domain.trim_end_matches('/'))))
    {
        return Ok(());
    }
    Err("is not on a permitted redirect domain.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> RegistrationConfig {
        RegistrationConfig {
            enabled: true,
            redirect_domains: vec!["https://claude.ai".into(), "http://localhost".into()],
            custom_schemes: vec!["cursor".into()],
        }
    }

    #[test]
    fn redirect_uris_must_be_on_a_permitted_domain() {
        let settings = settings();

        assert!(check_redirect_uri("https://claude.ai/api/mcp/auth_callback", &settings).is_ok());
        assert!(check_redirect_uri("http://localhost:6274/oauth/callback", &settings).is_ok());
        assert!(check_redirect_uri("https://claude.ai.evil.com/cb", &settings).is_err());
        assert!(check_redirect_uri("http://127.0.0.1:6274/cb", &settings).is_err());
        assert!(check_redirect_uri("https://user:pass@claude.ai/cb", &settings).is_err());
        assert!(check_redirect_uri("https://claude.ai/cb#fragment", &settings).is_err());
        assert!(check_redirect_uri(&format!("https://claude.ai/{}", "a".repeat(1024)), &settings).is_err());
    }

    #[test]
    fn custom_schemes_need_a_host() {
        let settings = settings();

        assert!(check_redirect_uri("cursor://anysphere.cursor-mcp/oauth/callback", &settings).is_ok());
        assert!(check_redirect_uri("vscode://callback", &settings).is_err());
        assert!(check_redirect_uri("cursor:callback", &settings).is_err());
    }
}
