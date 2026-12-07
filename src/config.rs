//! The package's settings, a config section the provider fills from the environment.
//!
//! ```ini
//! # The signing key, as PEM. Without them, storage/oauth-private.key and oauth-public.key.
//! PASSPORT_PRIVATE_KEY=
//! PASSPORT_PUBLIC_KEY=
//!
//! PASSPORT_ACCESS_TOKEN_DAYS=30
//! PASSPORT_REFRESH_TOKEN_DAYS=60
//! PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS=365
//!
//! # Dynamic client registration, which MCP clients such as Claude use to connect.
//! PASSPORT_REGISTRATION=true
//! PASSPORT_REDIRECT_DOMAINS=https://claude.ai,https://claude.com,http://localhost,http://127.0.0.1
//! PASSPORT_CUSTOM_SCHEMES=cursor,vscode
//! ```
//!
//! The application can change any of them in `with_config`, such as its scopes:
//!
//! ```ignore
//! .with_config(|config, _| {
//!     config.section_mut::<passport::PassportConfig>().scopes.push(passport::Scope::new("orders", "Read your orders"));
//! })
//! ```

use laravel::config::Env;
use laravel::time::SignedDuration;

/// The OAuth server's settings.
#[derive(Clone, Debug)]
pub struct PassportConfig {
    /// The issuer named in discovery metadata and tokens, `APP_URL` unless set. Read from
    /// `PASSPORT_ISSUER`.
    pub issuer: Option<String>,
    /// The PEM private key that signs access tokens. Read from `PASSPORT_PRIVATE_KEY`, or from
    /// `storage/oauth-private.key` when unset.
    pub private_key: Option<String>,
    /// The PEM public key that checks them. Read from `PASSPORT_PUBLIC_KEY`, or derived from the
    /// private key when unset.
    pub public_key: Option<String>,
    pub access_token_lifetime: SignedDuration,
    pub refresh_token_lifetime: SignedDuration,
    /// How long personal access tokens last. Read from `PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS`.
    pub personal_access_token_lifetime: SignedDuration,
    pub auth_code_lifetime: SignedDuration,
    /// How long a device's user has to approve it.
    pub device_code_lifetime: SignedDuration,
    /// How often a device may ask whether it's been approved.
    pub device_polling_interval: SignedDuration,
    /// The scopes clients may ask for.
    pub scopes: Vec<Scope>,
    /// The scopes a token gets when its request names none.
    pub default_scopes: Vec<String>,
    pub registration: RegistrationConfig,
    /// Days after which revoked and expired tokens and codes are deleted daily, or `None` to
    /// keep them.
    pub purge_after_days: Option<i64>,
    /// The morph type of the user model, which `oauth_clients.owner_type` names for the clients
    /// users own: `App\\Models\\User` unless set, as a Laravel application's user model is, so a
    /// PHP application sharing the database sees the same owners. Read from `PASSPORT_OWNER_TYPE`.
    pub owner_type: String,
    /// The name of the API cookie [`CreateFreshApiToken`](crate::CreateFreshApiToken) sets.
    pub cookie: String,
    /// Accept the API cookie without the CSRF token. Only set it when the cookie can't come from
    /// another site, such as with `SameSite=Strict`.
    pub ignore_csrf_token: bool,
    /// Days after which dynamically registered clients that hold no live token are deleted
    /// weekly, or `None` to keep them.
    pub prune_registered_clients_after_days: Option<i64>,
    /// Whether the password grant works, for clients made with
    /// [`create_password_client`](crate::clients::create_password_client) and users who implement
    /// [`OAuthUser::find_for_passport`](crate::OAuthUser::find_for_passport). Off unless
    /// `PASSPORT_PASSWORD_GRANT` is set: OAuth 2.1 drops it, since the client sees the password.
    pub password_grant: bool,
    /// Whether the implicit grant works, for clients made with
    /// [`create_implicit_client`](crate::clients::create_implicit_client): the authorization
    /// endpoint answers `response_type=token` with an access token in the redirect's fragment.
    /// Off unless `PASSPORT_IMPLICIT_GRANT` is set: OAuth 2.1 drops it, since the token travels in
    /// the URL.
    pub implicit_grant: bool,
    /// Whether Laravel Passport's JSON API routes are registered, for a page where users manage
    /// their clients and tokens: `/oauth/clients`, `/oauth/scopes`, `/oauth/tokens`, and
    /// `/oauth/personal-access-tokens`. Off unless `PASSPORT_JSON_API` is set.
    pub json_api: bool,
    /// Packages that add to what Passport issues, such as OpenID Connect's ID tokens.
    pub extensions: crate::extension::Extensions,
}

/// Dynamic client registration ([RFC 7591](https://datatracker.ietf.org/doc/html/rfc7591)).
#[derive(Clone, Debug)]
pub struct RegistrationConfig {
    /// Whether `POST /oauth/register` is open. Read from `PASSPORT_REGISTRATION`.
    pub enabled: bool,
    /// The origins a registered client's `http` and `https` redirect URIs must be on, such as
    /// `https://claude.ai`. `*` allows any, so anyone can register a client that redirects
    /// anywhere: then authorization errors for registered clients show a page instead of
    /// redirecting, so the server can't be used as an open redirect. Read from
    /// `PASSPORT_REDIRECT_DOMAINS`.
    pub redirect_domains: Vec<String>,
    /// Custom URI schemes native clients may redirect to, such as `cursor`. Read from
    /// `PASSPORT_CUSTOM_SCHEMES`.
    pub custom_schemes: Vec<String>,
}

/// A permission a client asks the user for.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Scope {
    pub id: String,
    pub description: String,
    /// Other scopes this one includes, such as `mcp:use` including `mcp:read` and `mcp:write`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub implies: Vec<String>,
}

impl Scope {
    #[must_use]
    pub fn new(id: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            description: description.into(),
            implies: Vec::new(),
        }
    }

    /// The scopes this one includes.
    #[must_use]
    pub fn implies(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.implies = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// The MCP scopes: `mcp:read` and `mcp:write`, and `mcp:use`, which laravel/mcp grants and
    /// which includes both.
    #[must_use]
    pub fn mcp() -> Vec<Self> {
        vec![
            Self::new("mcp:use", "Use MCP tools: read and change your data").implies(["mcp:read", "mcp:write"]),
            Self::new("mcp:read", "Read your data through MCP"),
            Self::new("mcp:write", "Create and change your data through MCP"),
        ]
    }
}

impl PassportConfig {
    pub(crate) fn from_env(env: &Env) -> Self {
        Self {
            issuer: env.get("PASSPORT_ISSUER"),
            private_key: env
                .get::<String>("PASSPORT_PRIVATE_KEY")
                .map(|key| key.replace("\\n", "\n")),
            public_key: env
                .get::<String>("PASSPORT_PUBLIC_KEY")
                .map(|key| key.replace("\\n", "\n")),
            access_token_lifetime: days(env.get("PASSPORT_ACCESS_TOKEN_DAYS").unwrap_or(30)),
            refresh_token_lifetime: days(env.get("PASSPORT_REFRESH_TOKEN_DAYS").unwrap_or(60)),
            personal_access_token_lifetime: days(env.get("PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS").unwrap_or(365)),
            auth_code_lifetime: SignedDuration::from_mins(10),
            device_code_lifetime: SignedDuration::from_mins(10),
            device_polling_interval: SignedDuration::from_secs(5),
            scopes: Scope::mcp(),
            default_scopes: Vec::new(),
            registration: RegistrationConfig {
                enabled: env.get("PASSPORT_REGISTRATION").unwrap_or(true),
                redirect_domains: env.get::<String>("PASSPORT_REDIRECT_DOMAINS").map_or_else(
                    || {
                        [
                            "https://claude.ai",
                            "https://claude.com",
                            "http://localhost",
                            "http://127.0.0.1",
                        ]
                        .map(str::to_owned)
                        .to_vec()
                    },
                    |domains| list(&domains),
                ),
                custom_schemes: list(&env.get::<String>("PASSPORT_CUSTOM_SCHEMES").unwrap_or_default()),
            },
            purge_after_days: Some(7),
            prune_registered_clients_after_days: Some(7),
            owner_type: env
                .get::<String>("PASSPORT_OWNER_TYPE")
                .unwrap_or_else(|| "App\\Models\\User".to_owned()),
            cookie: "laravel_token".to_owned(),
            ignore_csrf_token: false,
            password_grant: env.get("PASSPORT_PASSWORD_GRANT").unwrap_or(false),
            implicit_grant: env.get("PASSPORT_IMPLICIT_GRANT").unwrap_or(false),
            json_api: env.get("PASSPORT_JSON_API").unwrap_or(false),
            extensions: crate::extension::Extensions::default(),
        }
    }

    /// The scope registered as `id`.
    #[must_use]
    pub fn scope(&self, id: &str) -> Option<&Scope> {
        self.scopes.iter().find(|scope| scope.id == id)
    }

    /// `granted` with every scope they include, so `mcp:use` brings `mcp:read` and `mcp:write`.
    #[must_use]
    pub fn expand(&self, granted: &[String]) -> Vec<String> {
        let mut scopes: Vec<String> = Vec::new();
        let mut pending: Vec<String> = granted.to_vec();
        while let Some(id) = pending.pop() {
            if scopes.contains(&id) {
                continue;
            }
            if let Some(scope) = self.scope(&id) {
                pending.extend(scope.implies.iter().cloned());
            }
            scopes.push(id);
        }
        scopes
    }
}

fn days(days: i64) -> SignedDuration {
    SignedDuration::from_hours(days.max(0) * 24)
}

fn list(value: &str) -> Vec<String> {
    value
        .split([',', ' '])
        .map(|item| item.trim().trim_end_matches('/'))
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The package's config section.
pub(crate) fn config() -> PassportConfig {
    laravel::config().section::<PassportConfig>().clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_come_from_the_environment() {
        let config = PassportConfig::from_env(&Env::from_iter([
            ("PASSPORT_ACCESS_TOKEN_DAYS", "1"),
            ("PASSPORT_REDIRECT_DOMAINS", "https://claude.ai/, https://example.com"),
            ("PASSPORT_CUSTOM_SCHEMES", "cursor vscode"),
            ("PASSPORT_PRIVATE_KEY", "-----BEGIN-----\\nabc"),
        ]));

        assert_eq!(config.access_token_lifetime, SignedDuration::from_hours(24));
        assert_eq!(config.refresh_token_lifetime, SignedDuration::from_hours(60 * 24));
        assert_eq!(
            config.registration.redirect_domains,
            ["https://claude.ai", "https://example.com"]
        );
        assert_eq!(config.registration.custom_schemes, ["cursor", "vscode"]);
        assert_eq!(config.private_key.as_deref(), Some("-----BEGIN-----\nabc"));
        assert!(config.registration.enabled);
    }

    #[test]
    fn redirect_domains_default_to_claude_and_loopback() {
        let config = PassportConfig::from_env(&Env::from_iter::<[(&str, &str); 0]>([]));

        assert!(
            config
                .registration
                .redirect_domains
                .contains(&"https://claude.ai".to_owned())
        );
        assert!(
            config
                .registration
                .redirect_domains
                .contains(&"http://localhost".to_owned())
        );
    }

    #[test]
    fn scopes_expand_to_what_they_include() {
        let config = PassportConfig::from_env(&Env::from_iter::<[(&str, &str); 0]>([]));

        let mut expanded = config.expand(&["mcp:use".to_owned()]);
        expanded.sort();
        assert_eq!(expanded, ["mcp:read", "mcp:use", "mcp:write"]);
        assert_eq!(config.expand(&["mcp:read".to_owned()]), ["mcp:read"]);
    }
}
