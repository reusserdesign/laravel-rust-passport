use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_access_tokens", |table| {
            table.string("id").length(80).primary();
            table.foreign_id("user_id").nullable().index();
            table.foreign_uuid("client_id").index();
            table.string("name").nullable();
            table.json("scopes");
            table.boolean("revoked").default(false);
            table.timestamps();
            table.timestamp("expires_at");
        })
        .await
}
