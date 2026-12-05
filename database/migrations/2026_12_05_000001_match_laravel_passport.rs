use laravel::db::{AnyTransaction, Driver};

/// Brings the tables to Laravel Passport's schema, plus the columns this package adds, all
/// nullable or defaulted, so a PHP application sharing the database keeps working.
///
/// A database made by version 0.2 of this package is changed in place: a client's `user_id`
/// becomes its owner, `owner_type` and `owner_id`; JSON columns become the text columns Passport
/// keeps JSON in; and the columns codes no longer need go, since codes now carry them encrypted.
/// Refresh tokens issued before keep working.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let driver = tx.driver();

    if tx.schema().has_column("oauth_clients", "user_id").await? {
        tx.schema()
            .alter("oauth_clients", |table| {
                table.nullable_morphs("owner");
                table.string("provider").nullable();
            })
            .await?;
        let owner_type = laravel::config()
            .section::<crate::PassportConfig>()
            .owner_type
            .clone();
        let update = match driver {
            Driver::Postgres => "update oauth_clients set owner_id = user_id, owner_type = $1 where user_id is not null",
            _ => "update oauth_clients set owner_id = user_id, owner_type = ? where user_id is not null",
        };
        tx.query(update)
            .bind(owner_type)
            .statement()
            .await?;
        tx.schema()
            .alter("oauth_clients", |table| {
                table.drop_column("user_id");
            })
            .await?;
        json_to_text(tx, driver).await?;
    }

    if tx.schema().has_column("oauth_auth_codes", "code_challenge").await? {
        tx.schema()
            .alter("oauth_auth_codes", |table| {
                table.drop_column(["redirect_uri", "code_challenge", "code_challenge_method", "resource"]);
            })
            .await?;
    }

    if !tx.schema().has_column("oauth_clients", "skips_consent").await? {
        tx.schema()
            .alter("oauth_clients", |table| {
                table.boolean("skips_consent").default(false);
                table.boolean("registered").default(false);
                table.string("logo_uri").length(2048).nullable();
                table.string("client_uri").length(2048).nullable();
            })
            .await?;
    }
    Ok(())
}

/// Change the JSON columns to text, which SQLite's JSON columns already are.
async fn json_to_text(tx: &mut AnyTransaction<'_>, driver: Driver) -> laravel::Result<()> {
    let statements: &[&'static str] = match driver {
        Driver::Postgres => &[
            "alter table oauth_clients alter column redirect_uris type text using redirect_uris::text",
            "alter table oauth_clients alter column grant_types type text using grant_types::text",
            "alter table oauth_access_tokens alter column scopes type text using scopes::text",
            "alter table oauth_auth_codes alter column scopes type text using scopes::text",
            "alter table oauth_device_codes alter column scopes type text using scopes::text",
        ],
        Driver::MySql | Driver::MariaDb => &[
            "alter table oauth_clients modify redirect_uris text not null",
            "alter table oauth_clients modify grant_types text not null",
            "alter table oauth_access_tokens modify scopes text null",
            "alter table oauth_auth_codes modify scopes text null",
            "alter table oauth_device_codes modify scopes text not null",
        ],
        _ => &[],
    };
    for statement in statements {
        tx.query(*statement).statement().await?;
    }
    Ok(())
}
