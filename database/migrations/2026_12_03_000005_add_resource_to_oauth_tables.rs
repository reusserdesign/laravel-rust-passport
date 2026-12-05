use laravel::db::AnyTransaction;

/// The resource each access token is for (RFC 8707), such as an MCP server's URL, which this
/// package adds to Laravel Passport's `oauth_access_tokens`.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if tx.schema().has_column("oauth_access_tokens", "resource").await? {
        return Ok(());
    }
    tx.schema()
        .alter("oauth_access_tokens", |table| {
            table.text("resource").nullable();
        })
        .await
}
