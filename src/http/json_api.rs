//! Laravel Passport's JSON API, for a page where signed-in users manage their clients and
//! tokens. Registered when [`PassportConfig::json_api`](crate::PassportConfig::json_api) is on,
//! in the `web` group, for signed-in users:
//!
//! | Route | |
//! | --- | --- |
//! | `GET /oauth/clients`, `POST /oauth/clients` | The user's clients, and a new one |
//! | `PUT /oauth/clients/{client}`, `DELETE /oauth/clients/{client}` | Change or revoke one |
//! | `GET /oauth/scopes` | The scopes clients may ask for |
//! | `GET /oauth/tokens`, `DELETE /oauth/tokens/{token}` | Tokens the user granted clients, and revoking one |
//! | `GET /oauth/personal-access-tokens`, `POST /oauth/personal-access-tokens` | The user's personal access tokens, and a new one |
//! | `DELETE /oauth/personal-access-tokens/{token}` | Revoke one |

use laravel::auth::Authenticated;
use laravel::http::{Json, Request, Response, StatusCode};
use laravel::routing::Params;
use laravel::validation::invalid;
use serde_json::{Value, json};

use crate::OAuthUser;
use crate::clients::{self, NewClient};
use crate::config::config;
use crate::events::revoke_tokens;
use crate::models::{AccessToken, Client};

#[laravel::input]
pub struct ClientForm {
    name: Option<String>,
    redirect_uris: Option<Vec<String>>,
    /// Whether the client keeps a secret. Public clients, such as single-page and native apps,
    /// must use PKCE.
    confidential: Option<bool>,
}

#[laravel::input]
pub struct TokenForm {
    name: Option<String>,
    scopes: Option<Vec<String>>,
}

/// `GET /oauth/clients`
pub async fn clients_index<U: OAuthUser>(user: Authenticated<U>) -> laravel::Result<Json<Vec<Client>>> {
    Ok(Json(clients::for_user(user.auth_id()).await?))
}

/// `POST /oauth/clients`: a client that signs users in with the authorization code grant. The
/// answer holds `plain_secret`, shown only this once.
pub async fn clients_store<U: OAuthUser>(user: Authenticated<U>, request: Request) -> laravel::Result<Response> {
    let form: ClientForm = request.parse()?;
    let (name, redirect_uris) = client_fields(form.name, form.redirect_uris)?;
    let new = clients::create_authorization_code_client(
        name,
        redirect_uris,
        form.confidential.unwrap_or(true),
        Some(user.auth_id()),
    )
    .await?;
    Ok(Response::new(Json(new_client(new)?)).with_status(StatusCode::CREATED))
}

/// `PUT /oauth/clients/{client}`
pub async fn clients_update<U: OAuthUser>(
    user: Authenticated<U>,
    Params(id): Params<String>,
    request: Request,
) -> laravel::Result<Json<Client>> {
    let Some(client) = clients::find_for_user(&id, user.auth_id()).await? else {
        return Err(laravel::abort(404));
    };
    let form: ClientForm = request.parse()?;
    let (name, redirect_uris) = client_fields(form.name, form.redirect_uris)?;
    Ok(Json(clients::update(&client, name, redirect_uris).await?))
}

/// `DELETE /oauth/clients/{client}`
pub async fn clients_destroy<U: OAuthUser>(
    user: Authenticated<U>,
    Params(id): Params<String>,
) -> laravel::Result<Response> {
    let Some(client) = clients::find_for_user(&id, user.auth_id()).await? else {
        return Err(laravel::abort(404));
    };
    clients::delete(&client).await?;
    Ok(Response::new(()).with_status(StatusCode::NO_CONTENT))
}

/// `GET /oauth/scopes`
pub async fn scopes() -> Json<Value> {
    let settings = config();
    Json(json!(
        settings
            .scopes
            .iter()
            .map(|scope| json!({ "id": scope.id, "description": scope.description }))
            .collect::<Vec<_>>()
    ))
}

/// `GET /oauth/tokens`: the live tokens the user granted clients through a consent screen, each
/// with its client.
pub async fn tokens_index<U: OAuthUser>(user: Authenticated<U>) -> laravel::Result<Json<Vec<Value>>> {
    let tokens = AccessToken::query()
        .filter(
            AccessToken::user_id.eq(user.auth_id())
                & AccessToken::revoked.eq(false)
                & AccessToken::expires_at.is_future(),
        )
        .latest(AccessToken::created_at)
        .get()
        .await?;
    let mut listed = Vec::new();
    for token in tokens {
        let Some(client) = Client::find(token.client_id).await? else {
            continue;
        };
        if client.has_grant_type(crate::PERSONAL_ACCESS) {
            continue;
        }
        let mut entry = serde_json::to_value(&token)?;
        entry["client"] = json!({ "id": client.id.to_string(), "name": client.name });
        listed.push(entry);
    }
    Ok(Json(listed))
}

/// `DELETE /oauth/tokens/{token}`
pub async fn tokens_destroy<U: OAuthUser>(
    user: Authenticated<U>,
    Params(id): Params<String>,
) -> laravel::Result<Response> {
    let revoked =
        revoke_tokens(AccessToken::query().filter(AccessToken::id.eq(&id) & AccessToken::user_id.eq(user.auth_id())))
            .await?;
    if revoked == 0 {
        return Err(laravel::abort(404));
    }
    Ok(Response::new(()).with_status(StatusCode::NO_CONTENT))
}

/// `GET /oauth/personal-access-tokens`
pub async fn personal_tokens_index<U: OAuthUser>(user: Authenticated<U>) -> laravel::Result<Json<Vec<AccessToken>>> {
    Ok(Json(crate::tokens(user.auth_id()).await?))
}

/// `POST /oauth/personal-access-tokens`: the answer's `accessToken` is the token itself, shown
/// only this once, and `token` its record.
pub async fn personal_tokens_store<U: OAuthUser>(
    user: Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let form: TokenForm = request.parse()?;
    let name = required_name(form.name)?;
    let scopes = form.scopes.unwrap_or_default();
    let settings = config();
    if scopes.iter().any(|scope| settings.scope(scope).is_none()) {
        invalid!(scopes => "The scopes field must contain only registered scopes.");
    }
    let new = crate::create_token(user.auth_id(), name, scopes).await?;
    Ok(
        Response::new(Json(json!({ "accessToken": new.plain_text, "token": new.token })))
            .with_status(StatusCode::CREATED),
    )
}

/// `DELETE /oauth/personal-access-tokens/{token}`
pub async fn personal_tokens_destroy<U: OAuthUser>(
    user: Authenticated<U>,
    Params(id): Params<String>,
) -> laravel::Result<Response> {
    if !crate::revoke_token(user.auth_id(), &id).await? {
        return Err(laravel::abort(404));
    }
    Ok(Response::new(()).with_status(StatusCode::NO_CONTENT))
}

fn new_client(new: NewClient) -> laravel::Result<Value> {
    let mut body = serde_json::to_value(&new.client)?;
    body["plain_secret"] = json!(new.plain_secret);
    Ok(body)
}

fn required_name(name: Option<String>) -> laravel::Result<String> {
    let name = name.map(|name| name.trim().to_owned()).unwrap_or_default();
    if name.is_empty() {
        invalid!(name => "The name field is required.");
    }
    if name.chars().count() > 255 {
        invalid!(name => "The name field must not be greater than 255 characters.");
    }
    Ok(name)
}

/// A client's name and redirect URIs, checked: each URI an absolute URL without credentials or a
/// fragment.
fn client_fields(name: Option<String>, redirect_uris: Option<Vec<String>>) -> laravel::Result<(String, Vec<String>)> {
    let name = required_name(name)?;
    let redirect_uris = redirect_uris.unwrap_or_default();
    if redirect_uris.is_empty() {
        invalid!(redirect_uris => "The redirect uris field is required.");
    }
    let valid = |uri: &str| {
        url::Url::parse(uri).is_ok_and(|url| {
            url.username().is_empty() && url.password().is_none() && url.fragment().is_none() && url.has_host()
        })
    };
    if redirect_uris.iter().any(|uri| !valid(uri)) {
        invalid!(redirect_uris => "Each redirect URI must be a valid URL without credentials or a fragment.");
    }
    Ok((name, redirect_uris))
}
