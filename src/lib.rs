//! An OAuth 2 authorization server for Laravel for Rust, after Laravel Passport: authorization
//! codes with PKCE, rotating refresh tokens, client credentials, dynamic client registration for
//! MCP clients such as Claude, the device authorization grant, a consent screen, revocation,
//! discovery, personal access tokens, the password and implicit grants (off by default), and
//! Laravel Passport's JSON API.
//!
//! Register [`Passport`] with the application's providers and implement [`OAuthUser`] for the
//! user model. Then protect API routes with [`TokenGuard`]:
//!
//! ```ignore
//! use laravel::auth::Authenticate;
//!
//! laravel::Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(passport::Passport::<User>::new());
//!     })
//!     .with_routing(|routing, _| {
//!         routing.api(|route| {
//!             route.middleware(Authenticate::via::<passport::TokenGuard<User>>()).group(|route| {
//!                 route.get("/me", users::me);
//!             });
//!         });
//!     });
//! ```
//!
//! For an MCP server built with `laravel-mcp`, guard its route the same way, set
//! `MCP_AUTHORIZATION_SERVERS` to the application's URL, written out in full and equal to the
//! tokens' issuer, and check each tool's scope with [`mcp::authorize_tool`]:
//!
//! ```ignore
//! laravel_mcp::Mcp::new().web_with("/mcp/app", server.authorize_tools(|tool, request| async move {
//!     passport::mcp::authorize_tool(request.http(), &tool.name, tool.is_read_only()).await
//! }), |route| {
//!     route.middleware(Authenticate::via::<passport::TokenGuard<User>>());
//! })
//! ```
//!
//! MCP clients name the server they want a token for in the `resource` parameter
//! ([RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)). The token's audience is then that
//! URL, and it works only on requests to it, so a token for one MCP server can't reach another.
//! A resource must be a URL on this application.
//!
//! Browser clients, such as the MCP Inspector, call the token, registration, revocation, and
//! discovery endpoints from another origin. Allow them in the application's CORS settings: the
//! paths `oauth/*`, `.well-known/*`, and the MCP routes, the headers `authorization`,
//! `content-type`, and `mcp-*`, and expose `www-authenticate`.
//!
//! The application renders two Inertia pages: `oauth/authorize`, the consent screen, and
//! `oauth/authorize-expired`, for a consent screen that went stale. The consent screen gets
//! `client`, `scopes`, `includedScopes`, `authToken`, `csrfToken`, `approveUrl`, and `denyUrl`.
//! Approve and deny with native form posts of `_token` and `auth_token`, not Inertia visits,
//! since the answer redirects to the client's site. To approve fewer scopes than the client asked
//! for, such as read-only access, post them as `scope`.
//!
//! Signing keys come from `PASSPORT_PRIVATE_KEY`, or the files `passport:keys` writes. Tests
//! need neither: in the `testing` environment, a key is made once per process.

pub mod clients;
mod config;
mod console;
mod cookie;
mod crypt;
mod events;
pub mod extension;
mod guard;
mod http;
mod keys;
pub mod mcp;
pub mod models;
mod payloads;
mod personal;
mod provider;
#[cfg(feature = "testing")]
pub mod testing;
mod tokens;
mod user;

pub use config::{PassportConfig, RegistrationConfig, Scope};
pub use cookie::CreateFreshApiToken;
pub use events::{AccessTokenCreated, AccessTokenRevoked, RefreshTokenCreated};
pub use guard::{Scopes, Token, TokenGuard, token};
pub use http::connections::{Connection, connections, disconnect};
pub use http::device::DEVICE_CODE;
pub use http::metadata::authorization_server_metadata;
pub use keys::Keys;
pub use models::Client;
pub use personal::{ALL_SCOPES, NewToken, PERSONAL_ACCESS, create_token, personal_access_client, revoke_token, tokens};
pub use provider::Passport;
pub use tokens::issue_token;
pub use user::OAuthUser;
