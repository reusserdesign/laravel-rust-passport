use std::fmt;
use std::marker::PhantomData;

use laravel::auth::Authenticate;
use laravel::config::app::Environment;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::Throttle;

use crate::console::{MakeClient, MakeKeys, PruneClients, Purge};
use crate::guard::TokenGuard;
use crate::http::{authorize, connections, metadata, register, token};
use crate::keys::Keys;
use crate::{OAuthUser, PassportConfig};

/// Passport's service provider, for the application's user model `U`.
///
/// It adds the config section, the migrations, the signing keys and [`TokenGuard`] as
/// services, the commands, the daily purge and weekly client pruning, and the routes:
///
/// | Route | Group | |
/// | --- | --- | --- |
/// | `GET /oauth/authorize` | `web` | The consent screen, `oauth/authorize` |
/// | `POST /oauth/authorize` | `web`, signed in | Approve |
/// | `POST /oauth/authorize/deny`, `DELETE /oauth/authorize` | `web`, signed in | Deny |
/// | `GET /oauth/connections`, `DELETE /oauth/connections/{client}` | `web`, signed in | Connected apps |
/// | `POST /oauth/token`, `POST /oauth/revoke` | none | Tokens |
/// | `POST /oauth/register` | none | Dynamic client registration |
/// | `GET /.well-known/oauth-authorization-server`, `GET /.well-known/jwks.json` | none | Discovery |
pub struct Passport<U> {
    user: PhantomData<fn() -> U>,
}

impl<U> Passport<U> {
    #[must_use]
    pub const fn new() -> Self {
        Self { user: PhantomData }
    }
}

impl<U> Default for Passport<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> fmt::Debug for Passport<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passport")
    }
}

impl<U: OAuthUser> ServiceProvider for Passport<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(PassportConfig::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        let settings = app.config().section::<PassportConfig>().clone();

        app.migrations().add(laravel::db::migrations!("database/migrations"));
        app.singleton(async |app| {
            let config = app.config();
            let testing = matches!(config.app.env, Environment::Testing);
            Keys::load(
                config.section::<PassportConfig>(),
                &config.app.storage_path(""),
                testing,
            )
        });
        app.singleton(async |_| Ok(TokenGuard::<U>::new()));

        app.commands().add::<MakeKeys>();
        app.commands().add::<MakeClient>();
        app.commands().add::<Purge>();
        app.commands().add::<PruneClients>();
        if let Some(days) = settings.purge_after_days {
            app.schedule().command(format!("passport:purge --days={days}")).daily();
        }
        if let Some(days) = settings.prune_registered_clients_after_days {
            app.schedule()
                .command(format!("passport:prune-clients --days={days} --force"))
                .weekly();
        }

        app.routing().web(|route| {
            route
                .get("/oauth/authorize", authorize::show::<U>)
                .middleware((authorize::PromptNone, Authenticate));
            route.middleware(Authenticate).group(|route| {
                route.post("/oauth/authorize", authorize::approve::<U>);
                route.post("/oauth/authorize/deny", authorize::deny::<U>);
                route.delete("/oauth/authorize", authorize::deny::<U>);
                route.get("/oauth/connections", connections::index::<U>);
                route.delete("/oauth/connections/{client}", connections::destroy::<U>);
            });
        });

        let registration = settings.registration.enabled;
        app.routing().routes(move |route| {
            // Not throttled by IP: hosted clients such as claude.ai refresh for many users from
            // a few addresses, and codes and refresh tokens are too long to guess.
            route.post("/oauth/token", token::store);
            route.post("/oauth/revoke", token::revoke);
            if registration {
                route
                    .post("/oauth/register", register::store)
                    .middleware(Throttle::per_minute(10).bucket("passport.register"));
            }
            route.get("/.well-known/oauth-authorization-server", metadata::show);
            route.get("/.well-known/oauth-authorization-server/{*path}", metadata::show);
            route.get("/.well-known/jwks.json", metadata::jwks);
        });
    }
}
