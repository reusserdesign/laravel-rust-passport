# Passport for Laravel for Rust

An OAuth 2 authorization server for [Laravel for Rust](https://github.com/laravel/rust-framework), after [Laravel Passport](https://github.com/laravel/passport): authorization codes with PKCE, rotating refresh tokens with reuse detection, client credentials, the device authorization grant (RFC 8628), the password and implicit grants (off by default), dynamic client registration (RFC 7591) for MCP clients such as Claude, a consent screen, revocation (RFC 7009), discovery (RFC 8414), resource-bound tokens (RFC 8707), personal access tokens, and Passport's JSON API.

It uses Laravel Passport's tables, columns, and token formats, so it can share a database with a PHP application running Passport, or take one over: access tokens are RS256 JWTs signed with Passport's key files, `storage/oauth-private.key` and `storage/oauth-public.key`; authorization codes and refresh tokens are league/oauth2-server's payloads, encrypted with `APP_KEY`; and the `laravel_token` cookie is Passport's JWT. With the same database, `APP_KEY`, and keys, each side accepts the tokens, refresh tokens, and clients the other issued.

## Install

```toml
[dependencies]
laravel-rust-passport = "0.3"
```

The crate is `laravel-rust-passport`, and its library is `passport`, so code uses `passport::...`.

SQLite is on by default. For MySQL or PostgreSQL, turn off the default features and turn on `database-mysql` or `database-postgres`.

Implement `OAuthUser` for the user model, and register the provider:

```rust
impl passport::OAuthUser for User {
    async fn find_oauth_user(id: i64) -> laravel::Result<Option<Self>> {
        Self::find(id).await
    }
}

laravel::Application::configure().with_providers(|providers| {
    providers.add(passport::Passport::<User>::new());
});
```

Passport needs what a new application already has:

- Session authentication and the Inertia middleware in the `web` group.
- A login page, where guests sign in before the consent screen.
- A user model with an `i64` ID (the OAuth tables keep `user_id` as a big integer).

To limit who may connect, override `may_connect`. Passport asks when the consent screen opens, when the user approves, and on every request with a token:

```rust
fn may_connect(&self, _client: &passport::Client) -> bool {
    self.is_admin
}
```

Then run the migrations, which the provider registers, and create the signing keys and the personal access client:

```shell
laravel migrate
laravel passport:install
```

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `PASSPORT_PRIVATE_KEY`, `PASSPORT_PUBLIC_KEY` | `storage/oauth-private.key`, `storage/oauth-public.key` | PEM keys, PKCS#8 or PKCS#1. `\n` may be written out. The public key is derived when only the private one is set. |
| `PASSPORT_ISSUER` | `APP_URL` | The `iss` of tokens and metadata |
| `PASSPORT_ACCESS_TOKEN_DAYS` | `30` | |
| `PASSPORT_REFRESH_TOKEN_DAYS` | `60` | |
| `PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS` | `365` | |
| `PASSPORT_REGISTRATION` | `true` | Opens `POST /oauth/register` |
| `PASSPORT_REDIRECT_DOMAINS` | `https://claude.ai,https://claude.com,http://localhost,http://127.0.0.1` | Origins registered redirect URIs must be on. `*` allows any, which lets anyone register a client that sends users anywhere after consent: avoid it. With `*`, errors for registered clients show a page rather than redirecting. |
| `PASSPORT_CUSTOM_SCHEMES` | none | Schemes native clients may register redirect URIs with, such as `cursor,vscode` |
| `PASSPORT_PASSWORD_GRANT` | `false` | Turns on the [password grant](#password-and-implicit-grants) |
| `PASSPORT_IMPLICIT_GRANT` | `false` | Turns on the [implicit grant](#password-and-implicit-grants) |
| `PASSPORT_JSON_API` | `false` | Registers [Passport's JSON API](#json-api) |
| `PASSPORT_OWNER_TYPE` | `App\Models\User` | The morph type `oauth_clients.owner_type` names for clients users own, as PHP writes it |

Lists are separated by commas or spaces. In the `testing` environment without keys, a key is made once per process, so tests and CI need no key files.

Change anything else in `with_config`, such as the scopes (the MCP scopes `mcp:use`, `mcp:read` and `mcp:write` unless changed):

```rust
.with_config(|config, _| {
    let passport = config.section_mut::<passport::PassportConfig>();
    passport.scopes.push(passport::Scope::new("orders", "Read your orders"));
    passport.purge_after_days = Some(30);
})
```

A scope may include others, as `mcp:use` includes `mcp:read` and `mcp:write`: `Scope::new(...).implies([...])`.

## Routes

| Route | Group | |
| --- | --- | --- |
| `GET /oauth/authorize` | web | The consent screen, Inertia page `oauth/authorize` |
| `POST /oauth/authorize` | web, signed in | Approve |
| `POST /oauth/authorize/deny`, `DELETE /oauth/authorize` | web, signed in | Deny |
| `POST /oauth/token/refresh` | web, signed in | A fresh API cookie for [the application's own JavaScript](#the-applications-own-javascript) |
| `GET /oauth/connections`, `DELETE /oauth/connections/{client}` | web, signed in | The user's connected apps |
| `GET /oauth/device`, `GET /oauth/device/authorize` | web, signed in | Where users type in a device's code, Inertia page `oauth/device`, then its consent screen |
| `POST /oauth/device/authorize`, `POST /oauth/device/authorize/deny`, `DELETE /oauth/device/authorize` | web, signed in | Approve or deny a device |
| `POST /oauth/token`, `POST /oauth/revoke` | none | Tokens |
| `POST /oauth/device/code` | none, 30 a minute | A device starts the device flow |
| `POST /oauth/register` | none, 10 a minute | Dynamic client registration |
| `GET /.well-known/oauth-authorization-server[/{path}]`, `GET /.well-known/jwks.json` | none | Discovery |

Browser clients, such as the MCP Inspector, call the routes outside the `web` group from another origin. Allow `oauth/*`, `.well-known/*` and the MCP routes in the application's CORS settings, with the headers `authorization`, `content-type` and `mcp-*`, and expose `www-authenticate`.

### The consent screen

The application renders two Inertia pages:

- `oauth/authorize` gets `client` (`id`, `name`, `logoUri`, `clientUri`, `registered`, `redirectHost`), `scopes` and `includedScopes` (each `{id, description}`), `authToken`, `csrfToken`, `approveUrl` and `denyUrl`.
- `oauth/authorize-expired`, with a `409`, for a consent screen that went stale.

Approve and deny with native form posts of `_token` and `auth_token`, not Inertia visits, since the answer redirects to the client's site. To approve fewer scopes than the client asked for, such as read-only access, also post them as `scope`.

A client the user already approved for the same scopes goes straight through, unless it asks with `prompt=consent`. Dynamically registered clients always show the consent screen. `prompt=login` signs the user out and back in first, and `prompt=none` answers `login_required` or `consent_required` instead of showing a page.

### Devices

Devices without a browser or keyboard, such as a TV or a CLI, use the device authorization grant (RFC 8628). Create their client with `passport:client --device`, adding `--public` when the device can't keep a secret. The device posts its `client_id` and `scope` to `/oauth/device/code` and shows the user the `user_code` and `verification_uri` it gets back, then polls `/oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code` and its `device_code`, every `interval` seconds, until the user answers.

The application renders one more Inertia page, `oauth/device`, which gets `userCode`, `authorizeUrl`, `error` (why a code wasn't accepted, with a `422`) and `status` (`approved` or `denied` once the user answers). Its form sends `user_code` to `authorizeUrl` with a `GET`. A valid code opens the `oauth/authorize` consent screen with `device: true` and `userCode` added, whose approve and deny URLs lead back to `oauth/device`. Code entry is limited to 10 tries a minute for each user. The device's link, `verification_uri_complete`, only fills in the code on `oauth/device`, so the user still submits it. Since anyone can start a device flow and send someone the code, the consent screen should ask, when `device` is set, whether the device showing this code is in front of them.

### Password and implicit grants

Both are off by default, as in Laravel Passport, and OAuth 2.1 drops both: with the password grant the client sees the user's password, and with the implicit grant the token travels in the URL. Prefer the authorization code grant with PKCE.

With `PASSPORT_PASSWORD_GRANT=true`, a client made with `passport:client --password` trades a username and password for tokens, posting `grant_type=password`, `username`, `password` and `scope` to `/oauth/token`. Implement `find_for_passport` to find the user; `validate_for_passport_password_grant` checks the password against the user's hash unless overridden. Wrong passwords are limited to 5 a minute for each username and address.

```rust
impl passport::OAuthUser for User {
    // ...
    async fn find_for_passport(username: &str) -> laravel::Result<Option<Self>> {
        Self::query().filter(Self::email.eq(username.to_lowercase())).first().await
    }
}
```

With `PASSPORT_IMPLICIT_GRANT=true`, a client made with `passport:client --implicit` asks `/oauth/authorize` with `response_type=token`, and after consent gets an access token, without a refresh token, in its redirect URI's fragment.

### Connected apps

`passport::connections(user_id)` lists the clients a user has connected, with the scopes they hold, for a settings page. `passport::disconnect(user_id, client_id)` ends one at once. The `/oauth/connections` routes do the same as JSON and a `DELETE`.

## Guarding API routes

`TokenGuard` is a request guard for `Authenticate::via`, which lets through requests whose bearer token acts for a user. A client credentials token acts for no user, so check those with `Scopes::all` or `Scopes::any`, which answer `401` without a live token and `403` with `WWW-Authenticate: Bearer error="insufficient_scope"`:

```rust
use laravel::auth::Authenticate;

routing.api(|route| {
    route.middleware(Authenticate::via::<passport::TokenGuard<User>>()).group(|route| {
        route.get("/me", users::me);
    });
    route.get("/orders", orders::index).middleware(passport::Scopes::all(["orders"]));
});
```

`Scopes::client` is for routes that only other services call: it takes only a client credentials token, which acts for no user, with every scope it names, and answers `401` to a token that acts for a user:

```rust
route.post("/webhooks/orders", orders::sync).middleware(passport::Scopes::client(["orders"]));
```

`passport::token(&request)` returns the request's token, and `token.can(scope)` checks a scope, including those a granted scope implies.

## Managing clients

`passport::clients` makes, changes and revokes clients in code, as Laravel Passport's `ClientRepository` does:

```rust
let new = passport::clients::create_authorization_code_client("Dashboard", vec![redirect], true, Some(user.id)).await?;
// Show new.plain_secret once: only its hash is kept.

passport::clients::update(&new.client, "Renamed", vec![redirect]).await?;
let renewed = passport::clients::regenerate_secret(&new.client).await?;
passport::clients::delete(&new.client).await?; // Revokes it and its tokens.
```

There's one for each grant: `create_client_credentials_client`, `create_password_client`, `create_implicit_client`, `create_device_client` and `create_personal_access_client`. `for_user` and `find_for_user` find a user's clients.

### JSON API

With `PASSPORT_JSON_API=true`, Laravel Passport's JSON API routes are registered in the `web` group, for signed-in users managing their own clients and tokens from the application's front end:

| Route | |
| --- | --- |
| `GET /oauth/clients`, `POST /oauth/clients` | The user's clients, and a new one, from `name`, `redirect_uris` and `confidential`. The answer's `plain_secret` is shown once. |
| `PUT /oauth/clients/{client}`, `DELETE /oauth/clients/{client}` | Change or revoke one |
| `GET /oauth/scopes` | The scopes clients may ask for |
| `GET /oauth/tokens`, `DELETE /oauth/tokens/{token}` | Tokens the user granted clients, each with its `client`, and revoking one |
| `GET /oauth/personal-access-tokens`, `POST /oauth/personal-access-tokens` | The user's personal access tokens, and a new one from `name` and `scopes`. The answer's `accessToken` is shown once. |
| `DELETE /oauth/personal-access-tokens/{token}` | Revoke one |

## Personal access tokens

Users can make tokens for themselves, such as to call the API from a script, without an OAuth flow. They belong to the personal access client, which `passport:client --personal` creates:

```rust
let token = passport::create_token(user.id, "Deploy script", ["orders"]).await?;
// Show token.plain_text once: only its record is kept.
```

A token takes registered scopes, or `passport::ALL_SCOPES` (`*`), which grants every scope and which only personal access tokens may hold. It lasts `PASSPORT_PERSONAL_ACCESS_TOKEN_DAYS` and has no refresh token. `passport::tokens(user_id)` lists a user's live tokens for a settings page, and `passport::revoke_token(user_id, id)` revokes one. They aren't among the user's `passport::connections`.

## The application's own JavaScript

An application's front end can call its own API without handling tokens. Add `CreateFreshApiToken` to the `web` group:

```rust
.with_middleware(|middleware, _| {
    middleware.web(|web| {
        web.append(passport::CreateFreshApiToken::<User>::new());
    });
})
```

It gives a signed-in user's browser an encrypted `laravel_token` cookie on each `GET`, lasting as long as a session. `TokenGuard` and `Scopes` accept the cookie when the request also carries the session's CSRF token in an `X-CSRF-TOKEN` header, or in the `X-XSRF-TOKEN` header that Axios sends from the `XSRF-TOKEN` cookie, so another site can't use it. Such a request acts for the user with every scope, and its token's `transient` is set. `PassportConfig::cookie` renames the cookie, and `ignore_csrf_token` drops the CSRF check. A page kept open longer than a session can post to `/oauth/token/refresh` for a fresh cookie.

## Guarding MCP servers

For an MCP server built with [laravel-rust-mcp](https://github.com/reusserdesign/laravel-rust-mcp), guard its route the same way, set `MCP_AUTHORIZATION_SERVERS` to the application's URL (equal to the tokens' issuer), and check each tool's scope with `passport::mcp::authorize_tool`. Read-only tools need `mcp:read`, others `mcp:write`, and `mcp:use` grants both:

```rust
laravel_mcp::Mcp::new().web_with("/mcp/app", server.authorize_tools(|tool, request| async move {
    passport::mcp::authorize_tool(request.http(), &tool.name, tool.is_read_only()).await
}), |route| {
    route.middleware(Authenticate::via::<passport::TokenGuard<User>>());
})
```

It returns a `403` naming the missing scope, which the model sees. Without an HTTP request, such as over stdio, the call is allowed.

MCP clients name the server they want a token for in the `resource` parameter (RFC 8707). The token's audience is then that URL, and it works only on requests to it, so a token for one MCP server can't reach another. A resource must be a URL on this application.

## Events

Passport dispatches `AccessTokenCreated` for each access token it issues, `RefreshTokenCreated` for each refresh token, and `AccessTokenRevoked` for each live access token it revokes, whether through `/oauth/revoke`, a refresh, a disconnection, `passport::revoke_token`, or a reused code or refresh token ending a grant. Listen for them as for any event:

```rust
#[laravel::event::listener]
async fn audit(event: laravel::event::Event<passport::AccessTokenCreated>) -> laravel::Result<()> {
    audit::record("token.created", &event.token_id).await
}
```

A package's listeners are discovered only in the application's own crate, so put this one there.

## Extending Passport

Packages that build on Passport, such as [laravel-rust-passport-oidc](https://github.com/reusserdesign/laravel-rust-passport-oidc) for OpenID Connect, implement `passport::extension::Extension` and add it to `PassportConfig::extensions`. An extension may carry fields from the authorization request in the authorization code, such as a `nonce`, which it gets back at the token endpoint, and add fields to the token endpoint's answer, such as an `id_token`. The code is encrypted, so clients can't read or change what it carries, and a PHP application sharing the database keeps the fields as they are.

`Keys::sign_with_header` signs other tokens with Passport's key, such as with a different `kid` or `typ`, and `Keys::verify_signature` checks one's signature without its times.

## Commands

| Command | |
| --- | --- |
| `passport:install` | Create the signing keys, unless they exist or come from the environment, and the personal access client, unless there is one. |
| `passport:keys [--force]` | Create the signing keys. `--force` replaces them and ends every grant. |
| `passport:client --name=... [--redirect-uri=...]... [--public] [--client-credentials] [--skip-consent] [--user=ID]` | Create a client. The secret is shown once. |
| `passport:client --personal [--name=...]` | Create the personal access client. |
| `passport:client --device --name=... [--public]` | Create a client for devices. |
| `passport:client --password --name=... [--public]` | Create a client for the password grant. |
| `passport:client --implicit --name=... --redirect-uri=...` | Create a client for the implicit grant. |
| `passport:purge [--days=7] [--hours=N] [--revoked] [--expired]` | Delete expired and revoked codes and tokens. `--hours` replaces `--days`, and `--revoked` or `--expired` deletes only that kind. Scheduled daily. |
| `passport:prune-clients [--days=7] [--force]` | Delete registered clients without a live token. Scheduled weekly. |

## Sharing a database with a PHP application

Point both at the same database, with the same `APP_KEY` and Passport keys. The migrations create only the tables that don't exist yet, so after PHP's own Passport migrations they add just this package's columns to `oauth_clients` (`skips_consent`, `registered`, `logo_uri`, `client_uri`) and `oauth_access_tokens` (`resource`), all with defaults, which PHP ignores. `tests/php_compat.rs` checks the round trip against a Laravel application running Passport 13.

### Upgrading from 0.2

Version 0.2 kept its own schema. Its migrations keep their names, and a new one changes a 0.2 database in place: a client's `user_id` becomes `owner_type` and `owner_id`, JSON columns become text, and authorization codes lose the columns they now carry encrypted. Access tokens and refresh tokens issued by 0.2 keep working; refreshing one returns a refresh token in Passport's format.

## Differences from Laravel Passport

- The authorization code grant always requires PKCE (S256) from public clients.
- One user type for each install, rather than a provider for each client: clients keep Passport's `owner_type`, `owner_id`, and `provider` columns, and the owner is a user of `PASSPORT_OWNER_TYPE`.
- Client secrets are always hashed, so there's no `passport:hash`.
- Beyond Passport: dynamic client registration, discovery and JWKS, revocation (RFC 7009), resource-bound tokens (RFC 8707), refresh token reuse detection, and MCP scopes.

## Testing an application

With the `testing` feature, an application's tests call guarded routes without an OAuth flow, as Laravel Passport's `Passport::actingAs` and `actingAsClient` do:

```toml
[dev-dependencies]
laravel-rust-passport = { version = "0.3", features = ["testing"] }
```

```rust
let token = passport::testing::acting_as(&app, &user, ["orders"]).await;
app.get("/api/orders").token(&token).await.assert_ok();

let token = passport::testing::acting_as_client(&app, None, ["orders"]).await;
app.post("/webhooks/orders").token(&token).await.assert_ok();
```

Each returns a real access token, so scopes, `Scopes::client` and `passport::token` behave as in production. `passport::issue_token` issues such a token directly, skipping the grants' checks, for tests and other trusted code.

## Testing this package

```shell
cargo test --all-features
```

The tests use SQLite in memory. To run them on PostgreSQL or MySQL, name a database in `PASSPORT_TEST_DATABASE_URL`, and each test borrows a copy beside it, such as `passport_1`, which it creates and wipes:

```shell
PASSPORT_TEST_DATABASE_URL=postgres://postgres@127.0.0.1/passport cargo test --all-features
```

## License

MIT. See [LICENSE](LICENSE).
