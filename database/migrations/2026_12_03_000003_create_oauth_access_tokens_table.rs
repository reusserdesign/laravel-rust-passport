use laravel::db::AnyTransaction;

/// Laravel Passport's `oauth_access_tokens`.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // A database shared with a PHP application has the table already, from its own migration.
    if tx.schema().has_table("oauth_access_tokens").await? {
        return Ok(());
    }
    tx.schema()
        .create("oauth_access_tokens", |table| {
            table.char("id").length(80).primary();
            table.foreign_id("user_id").nullable().index();
            table.foreign_uuid("client_id");
            table.string("name").nullable();
            table.text("scopes").nullable();
            table.boolean("revoked");
            table.timestamps();
            table.date_time("expires_at").nullable();
        })
        .await
}
