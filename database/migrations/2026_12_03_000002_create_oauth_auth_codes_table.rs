use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_auth_codes", |table| {
            table.string("id").length(80).primary();
            table.foreign_id("user_id").index();
            table.foreign_uuid("client_id").index();
            table.json("scopes");
            table.text("redirect_uri").nullable();
            table.string("code_challenge").nullable();
            table.string("code_challenge_method").length(10).nullable();
            table.boolean("revoked").default(false);
            table.timestamp("expires_at");
        })
        .await
}
