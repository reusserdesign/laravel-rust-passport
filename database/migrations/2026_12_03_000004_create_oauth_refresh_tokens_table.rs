use laravel::db::AnyTransaction;

/// Laravel Passport's `oauth_refresh_tokens`.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // A database shared with a PHP application has the table already, from its own migration.
    if tx.schema().has_table("oauth_refresh_tokens").await? {
        return Ok(());
    }
    tx.schema()
        .create("oauth_refresh_tokens", |table| {
            table.char("id").length(80).primary();
            table.char("access_token_id").length(80).index();
            table.boolean("revoked");
            table.date_time("expires_at").nullable();
        })
        .await
}
