use laravel::db::AnyTransaction;

/// Laravel Passport's `oauth_device_codes`.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // A database shared with a PHP application has the table already, from its own migration.
    if tx.schema().has_table("oauth_device_codes").await? {
        return Ok(());
    }
    tx.schema()
        .create("oauth_device_codes", |table| {
            table.char("id").length(80).primary();
            table.foreign_id("user_id").nullable().index();
            table.foreign_uuid("client_id").index();
            table.char("user_code").length(8).unique();
            table.text("scopes");
            table.boolean("revoked");
            table.date_time("user_approved_at").nullable();
            table.date_time("last_polled_at").nullable();
            table.date_time("expires_at").nullable();
        })
        .await
}
