use laravel::db::AnyTransaction;

/// The resource each code and token is for (RFC 8707), such as an MCP server's URL.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .alter("oauth_auth_codes", |table| {
            table.text("resource").nullable();
        })
        .await?;
    tx.schema()
        .alter("oauth_access_tokens", |table| {
            table.text("resource").nullable();
        })
        .await
}
