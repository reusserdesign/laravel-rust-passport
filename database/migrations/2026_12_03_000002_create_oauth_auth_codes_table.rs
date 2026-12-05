use laravel::db::AnyTransaction;

/// Laravel Passport's `oauth_auth_codes`.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // A database shared with a PHP application has the table already, from its own migration.
    if tx.schema().has_table("oauth_auth_codes").await? {
        return Ok(());
    }
    tx.schema()
        .create("oauth_auth_codes", |table| {
            table.char("id").length(80).primary();
            table.foreign_id("user_id").index();
            table.foreign_uuid("client_id");
            table.text("scopes").nullable();
            table.boolean("revoked");
            table.date_time("expires_at").nullable();
        })
        .await
}
