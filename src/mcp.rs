//! Scopes for MCP tools: read-only tools need `mcp:read`, and every other tool needs `mcp:write`.
//! `mcp:use` grants both.
//!
//! Call [`authorize_tool`] from laravel-mcp's `Server::authorize_tools`, which runs before a
//! tool does and turns an error into a tool result the model sees:
//!
//! ```ignore
//! server.authorize_tools(|tool, request| async move {
//!     passport::mcp::authorize_tool(request.http(), &tool.name, tool.is_read_only()).await
//! })
//! ```

use laravel::http::Request;

/// Allow the call of the tool `name` when the request's access token has the scope it needs.
/// Without an HTTP request, such as over stdio, the person running the server is the user, so
/// the call is allowed.
///
/// # Errors
///
/// A `403` that names the missing scope, which the model sees and can relay. Fails too when the
/// signing key or the database does.
pub async fn authorize_tool(request: Option<&Request>, name: &str, read_only: bool) -> laravel::Result<()> {
    let Some(request) = request else {
        return Ok(());
    };
    let scope = if read_only { "mcp:read" } else { "mcp:write" };
    if crate::token(request).await?.is_some_and(|token| token.can(scope)) {
        return Ok(());
    }
    Err(laravel::abort_with(
        403,
        format!("The \"{name}\" tool needs the \"{scope}\" scope. Reconnect and approve that access."),
    ))
}
