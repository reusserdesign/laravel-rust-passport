//! Passport's route handlers.

pub(crate) mod authorize;
pub(crate) mod connections;
pub(crate) mod device;
pub(crate) mod json_api;
pub(crate) mod metadata;
pub(crate) mod password;
pub(crate) mod register;
pub(crate) mod token;

use laravel::http::{Redirect, Request, Response};

/// Send the browser to `url`, on another site such as the client's. An Inertia visit can't
/// follow a redirect to another origin, so it gets a full page load instead.
pub(crate) fn away(request: &Request, url: &str) -> laravel::Result<Response> {
    if request.header("x-inertia").is_some() {
        return Ok(Response::new(laravel::inertia::location(url)?));
    }
    Ok(Response::new(Redirect::to(url)))
}

/// `url` with `params` as its fragment, where the implicit grant puts its answers, so they never
/// reach a server.
pub(crate) fn with_fragment(url: &str, params: &[(&str, Option<&str>)]) -> String {
    let Ok(mut parsed) = url::Url::parse(url) else {
        return url.to_owned();
    };
    let fragment: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            params
                .iter()
                .filter_map(|(name, value)| value.map(|value| (*name, value))),
        )
        .finish();
    parsed.set_fragment(Some(&fragment));
    parsed.to_string()
}

/// `url` with `params` added to its query string.
pub(crate) fn with_query(url: &str, params: &[(&str, Option<&str>)]) -> String {
    let Ok(mut parsed) = url::Url::parse(url) else {
        return url.to_owned();
    };
    {
        let mut query = parsed.query_pairs_mut();
        for (name, value) in params {
            if let Some(value) = value {
                query.append_pair(name, value);
            }
        }
    }
    parsed.to_string()
}
