use laravel::db::AnyTransaction;

/// The device authorization grant's pending codes (RFC 8628).
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_device_codes", |table| {
            table.string("id").length(80).primary();
            table.foreign_id("user_id").nullable().index();
            table.foreign_uuid("client_id").index();
            table.string("user_code").length(8).unique();
            table.json("scopes");
            table.boolean("revoked").default(false);
            table.timestamp("user_approved_at").nullable();
            table.timestamp("last_polled_at").nullable();
            table.timestamp("expires_at");
        })
        .await
}
