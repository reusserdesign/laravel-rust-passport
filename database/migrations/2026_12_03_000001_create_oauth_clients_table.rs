use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_clients", |table| {
            table.uuid("id").primary();
            table.foreign_id("user_id").nullable().index();
            table.string("name");
            table.string("secret").nullable();
            table.json("redirect_uris");
            table.json("grant_types");
            table.boolean("skips_consent").default(false);
            table.boolean("registered").default(false);
            table.string("logo_uri").length(2048).nullable();
            table.string("client_uri").length(2048).nullable();
            table.boolean("revoked").default(false);
            table.timestamps();
        })
        .await
}
