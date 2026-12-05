use laravel::db::AnyTransaction;

/// Laravel Passport's `oauth_clients`.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    // A database shared with a PHP application has the table already, from its own migration.
    if tx.schema().has_table("oauth_clients").await? {
        return Ok(());
    }
    tx.schema()
        .create("oauth_clients", |table| {
            table.uuid("id").primary();
            table.nullable_morphs("owner");
            table.string("name");
            table.string("secret").nullable();
            table.string("provider").nullable();
            table.text("redirect_uris");
            table.text("grant_types");
            table.boolean("revoked");
            table.timestamps();
        })
        .await
}
