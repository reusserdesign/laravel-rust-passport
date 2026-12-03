use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_refresh_tokens", |table| {
            table.string("id").length(80).primary();
            table.string("access_token_id").length(80).index();
            table.boolean("revoked").default(false);
            table.timestamp("expires_at");
        })
        .await
}
