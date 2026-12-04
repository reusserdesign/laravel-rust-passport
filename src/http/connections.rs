//! The applications a user has connected, for a settings page that lets them disconnect one.

use std::collections::BTreeMap;

use laravel::auth::Authenticated;
use laravel::http::{Json, Redirect};
use laravel::routing::Params;
use laravel::str::Uuid;
use laravel::time::Timestamp;
use serde::Serialize;

use crate::OAuthUser;
use crate::models::{AccessToken, Client, RefreshToken};
use crate::tokens::{now, revoke_grant};

/// An application the user granted access, with a token or refresh token still live.
#[derive(Clone, Debug, Serialize)]
pub struct Connection {
    pub client_id: Uuid,
    pub name: String,
    pub logo_uri: Option<String>,
    pub client_uri: Option<String>,
    pub scopes: Vec<String>,
    pub connected_at: Timestamp,
}

/// The applications `user_id` has connected, most recent first.
///
/// # Errors
///
/// Fails when the database does.
pub async fn connections(user_id: i64) -> laravel::Result<Vec<Connection>> {
    let tokens = AccessToken::query()
        .filter(AccessToken::user_id.eq(user_id) & AccessToken::revoked.eq(false))
        .get()
        .await?;
    let ids: Vec<String> = tokens.iter().map(|token| token.id.clone()).collect();
    let refreshable: Vec<String> = RefreshToken::query()
        .filter(
            RefreshToken::access_token_id.is_in(&ids)
                & RefreshToken::revoked.eq(false)
                & RefreshToken::expires_at.is_future(),
        )
        .pluck(RefreshToken::access_token_id)
        .await?;

    let current = now();
    let mut by_client: BTreeMap<Uuid, (Vec<String>, Timestamp)> = BTreeMap::new();
    for token in tokens
        .into_iter()
        .filter(|token| token.expires_at > current || refreshable.contains(&token.id))
    {
        let entry = by_client
            .entry(token.client_id)
            .or_insert_with(|| (Vec::new(), token.created_at));
        for scope in token.scopes.0 {
            if !entry.0.contains(&scope) {
                entry.0.push(scope);
            }
        }
        entry.1 = entry.1.min(token.created_at);
    }

    let mut connections = Vec::new();
    for (client_id, (scopes, connected_at)) in by_client {
        // Personal access tokens are the user's own, which `tokens` lists.
        let Some(client) = Client::find(client_id)
            .await?
            .filter(|client| !client.has_grant_type(crate::PERSONAL_ACCESS))
        else {
            continue;
        };
        connections.push(Connection {
            client_id,
            name: client.name,
            logo_uri: client.logo_uri,
            client_uri: client.client_uri,
            scopes,
            connected_at,
        });
    }
    connections.sort_by_key(|connection| std::cmp::Reverse(connection.connected_at));
    Ok(connections)
}

/// Disconnect `client` from `user_id`: every token the user granted it stops working at once.
///
/// # Errors
///
/// Fails when the database does.
pub async fn disconnect(user_id: i64, client: Uuid) -> laravel::Result<()> {
    revoke_grant(user_id, client).await?;
    Ok(())
}

/// `GET /oauth/connections`
pub async fn index<U: OAuthUser>(user: Authenticated<U>) -> laravel::Result<Json<Vec<Connection>>> {
    Ok(Json(connections(user.auth_id()).await?))
}

/// `DELETE /oauth/connections/{client}`
pub async fn destroy<U: OAuthUser>(user: Authenticated<U>, Params(client): Params<Uuid>) -> laravel::Result<Redirect> {
    disconnect(user.auth_id(), client).await?;
    Ok(Redirect::back().status(303))
}
