//! A host application for the tests: a `User` model, Passport's provider, API routes, and helpers
//! that walk through the OAuth flow as a client and a browser would.
#![allow(dead_code)]

use laravel::auth::{Authenticatable, Authenticate, Authenticated, RememberToken};
use laravel::config::database::ConnectionConfig;
use laravel::hash::PasswordHash;
use laravel::model::{create, model};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use passport::{OAuthUser, Passport, Scopes, TokenGuard};

laravel::db::migrations!(fn migrations = "tests/fixtures/migrations");

pub use serde_json::{Value, json};

/// The PKCE pair from RFC 7636, appendix B.
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
pub const REDIRECT_URI: &str = "https://claude.ai/api/mcp/auth_callback";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl OAuthUser for User {
    async fn find_oauth_user(id: i64) -> laravel::Result<Option<Self>> {
        Self::find(id).await
    }

    fn may_connect(&self, _client: &passport::Client) -> bool {
        self.email != "blocked@example.com"
    }

    async fn find_for_passport(username: &str) -> laravel::Result<Option<Self>> {
        Self::query()
            .filter(Self::email.eq(username.to_lowercase()))
            .first()
            .await
    }
}

struct HandleInertiaRequests;

impl laravel::inertia::Middleware for HandleInertiaRequests {
    async fn share(&self, _request: &laravel::http::Request) -> laravel::Result<laravel::inertia::Props> {
        Ok(laravel::inertia::props! {})
    }
}

async fn login() -> &'static str {
    "Log in"
}

/// Sign in through the session, as a login form does.
async fn log_in_as(
    auth: laravel::auth::Auth<User>,
    laravel::routing::Params(id): laravel::routing::Params<i64>,
) -> laravel::Result<&'static str> {
    let user = User::find(id).await?.expect("the user exists");
    auth.login(&user).await?;
    Ok("Signed in")
}

async fn me(user: Authenticated<User>) -> laravel::http::Json<Value> {
    laravel::http::Json(json!({ "id": user.id, "email": user.email }))
}

async fn token(request: laravel::http::Request) -> laravel::Result<laravel::http::Json<Value>> {
    let token = passport::token(&request)
        .await?
        .expect("the middleware checked the token");
    Ok(laravel::http::Json(
        json!({ "user_id": token.user_id, "scopes": token.scopes, "can_write": token.can("mcp:write") }),
    ))
}

/// A tool call as laravel-mcp's `authorize_tools` makes it. Tools named `show-*` are read-only.
async fn call_tool(
    laravel::routing::Params(name): laravel::routing::Params<String>,
    request: laravel::http::Request,
) -> laravel::Result<&'static str> {
    passport::mcp::authorize_tool(Some(&request), &name, name.starts_with("show-")).await?;
    Ok("called")
}

pub fn app() -> Application {
    app_with(|_| {})
}

/// The database the tests run on: SQLite in memory, or the PostgreSQL or MySQL database
/// `PASSPORT_TEST_DATABASE_URL` names, which each test borrows a numbered copy of.
fn database_url() -> Option<String> {
    std::env::var("PASSPORT_TEST_DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty())
}

pub fn app_with(configure: impl FnOnce(&mut laravel::config::Config) + 'static) -> Application {
    let url = database_url();
    let builder = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(move |config, _| {
            let mut connection = ConnectionConfig::new(url.as_deref().unwrap_or("sqlite::memory:"));
            connection.max_connections = 1;
            config.database.default = "app".into();
            config.database.add_connection("app", connection);
            configure(config);
        });
    let builder = if database_url().is_some() {
        builder.refresh_database()
    } else {
        builder
    };
    builder
        .with_providers(|providers| {
            providers.add(Passport::<User>::new());
        })
        .with_migrations(migrations())
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<User>>();
            auth.__page(laravel::auth::__PageKind::Login, login, concat!(file!(), ":", line!()));
        })
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.append(laravel::inertia::middleware(HandleInertiaRequests));
                web.append(passport::CreateFreshApiToken::<User>::new());
            });
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/login", login);
                route.post("/test/login/{id}", log_in_as);
            });
            routing.routes(|route| {
                route
                    .get("/api/me", me)
                    .middleware(Authenticate::via::<TokenGuard<User>>());
                route
                    .get("/api/token", token)
                    .middleware(Scopes::any(Vec::<String>::new()));
                route.get("/api/write", token).middleware(Scopes::all(["mcp:write"]));
                route.get("/api/client", token).middleware(Scopes::client(["mcp:read"]));
                route
                    .get("/mcp/app", me)
                    .middleware(Authenticate::via::<TokenGuard<User>>());
                route
                    .get("/mcp/other", me)
                    .middleware(Authenticate::via::<TokenGuard<User>>());
                route
                    .get("/mcp/tools/{name}", call_tool)
                    .middleware(Authenticate::via::<TokenGuard<User>>());
            });
        })
        .create()
}

/// Migrate, then create Taylor.
pub async fn with_user(app: &Application, email: &str) -> User {
    app.command("migrate").await.assert_successful();
    app.scope(async || {
        create!(User {
            name: "Taylor",
            email: email,
            password: None::<PasswordHash>,
        })
        .await
    })
    .await
    .unwrap()
}

pub async fn taylor(app: &Application) -> User {
    with_user(app, "taylor@example.com").await
}

/// Register a client the way Claude does, returning its ID.
pub async fn register(app: &Application) -> String {
    let response = app
        .post("/oauth/register")
        .json(json!({ "client_name": "Claude", "redirect_uris": [REDIRECT_URI] }))
        .await;
    response.assert_created();
    response.json()["client_id"].as_str().unwrap().to_owned()
}

pub fn authorize_url(client_id: &str, scope: &str) -> String {
    format!(
        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={}&scope={}&state=xyz&code_challenge={CHALLENGE}&code_challenge_method=S256",
        encode(REDIRECT_URI),
        encode(scope),
    )
}

pub fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// Open the consent screen as `user`, returning the response and its `authToken`.
pub async fn api(app: &Application, path: &str, token: &Value) -> TestResponse {
    app.get(path)
        .header("accept", "application/json")
        .token(token.as_str().unwrap())
        .await
}

pub async fn consent(app: &Application, user: &User, url: &str) -> (TestResponse, String) {
    let response = app.get(url).header("x-inertia", "true").acting_as(user).await;
    response.assert_ok();
    let token = response.json()["props"]["authToken"].as_str().unwrap().to_owned();
    (response, token)
}

pub async fn approve(app: &Application, user: &User, screen: &TestResponse, form: Value) -> TestResponse {
    app.post("/oauth/authorize")
        .acting_as(user)
        .with_cookies_from(screen)
        .form(form)
        .await
}

/// A query parameter of the redirect's `Location`.
pub fn redirect_param(response: &TestResponse, name: &str) -> Option<String> {
    let location = response.header("location").expect("the response redirects");
    let url = url::Url::parse(location).expect("the redirect is a full URL");
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// Walk the whole flow: register, consent, approve, and exchange the code. Returns the client
/// ID and the token response.
pub async fn connect(app: &Application, user: &User, scope: &str) -> (String, Value) {
    let client_id = register(app).await;
    let (screen, auth_token) = consent(app, user, &authorize_url(&client_id, scope)).await;
    let approved = approve(app, user, &screen, json!({ "auth_token": auth_token })).await;
    let code = redirect_param(&approved, "code").expect("the redirect carries a code");
    let tokens = exchange(app, &client_id, &code).await;
    tokens.assert_ok();
    (client_id, tokens.json())
}

pub async fn exchange(app: &Application, client_id: &str, code: &str) -> TestResponse {
    app.post("/oauth/token")
        .form(json!({
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": VERIFIER,
        }))
        .await
}

pub async fn refresh(app: &Application, client_id: &str, refresh_token: &str) -> TestResponse {
    app.post("/oauth/token")
        .form(json!({ "grant_type": "refresh_token", "client_id": client_id, "refresh_token": refresh_token }))
        .await
}

/// Make a client credentials client, returning its ID and secret.
pub async fn client_credentials(app: &Application, name: &str) -> (String, String) {
    let output = app
        .command_args(["passport:client", "--name", name, "--client-credentials"])
        .await;
    output.assert_successful();
    let stderr = output.error_output();
    let mut lines = stderr.lines().map(str::trim);
    let id = lines
        .clone()
        .skip_while(|line| !line.contains("Client ID"))
        .nth(1)
        .expect("the command prints the ID")
        .to_owned();
    let secret = lines
        .by_ref()
        .skip_while(|line| !line.contains("Client secret"))
        .nth(1)
        .expect("the command prints the secret")
        .to_owned();
    (id, secret)
}
