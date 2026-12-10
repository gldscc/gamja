//! Console UI trait, per-binary static dashboard asset serving, and the admin
//! `/console/api/operations` handler.

use auth::http::wire::{checked_security_headers, text};
#[cfg(feature = "admin")]
use auth::{
    Authority,
    http::wire::{body, json_no_store_response},
};
use bytes::Bytes;
pub use contracts::console::{ConsoleAsset, ConsoleUi};
#[cfg(feature = "admin")]
use http::Request;
use http::{Method, Response};
#[cfg(feature = "admin")]
use http_body_util::BodyExt;
use http_body_util::Full;
use model::{Error, Result};

/// Bundle lookup receiving bundle-relative paths (`/console/`, `/console/assets/*`, `/console/404`).
pub(crate) type AssetLookup = fn(&str) -> Option<ConsoleAsset>;

/// Serve one binary's console shell + assets mounted under `root` (`/console/` for the admin
/// console, `/console/user/` for the user portal). Other non-API `/console/*` pages render the
/// bundle's `404` page; `/console/api/*` and non-console paths return `None`.
pub(crate) fn console_static_response(
    root: &'static str,
    lookup: AssetLookup,
    method: &Method,
    path: &str,
) -> Result<Option<Response<Full<Bytes>>>> {
    let root_bare = root.trim_end_matches('/');
    let redirect = path == "/"
        || path == "/console"
        || path == root_bare
        || (path == "/console/" && root != "/console/");
    if method == Method::GET && redirect {
        let mut response = text(303, "");
        response
            .headers_mut()
            .insert(http::header::LOCATION, http::HeaderValue::from_static(root));
        return Ok(Some(response));
    }
    let bundle_path = if path == root {
        Some("/console/".to_owned())
    } else {
        path.strip_prefix(root)
            .and_then(|rest| rest.strip_prefix("assets/"))
            .map(|asset| format!("/console/assets/{asset}"))
    };
    let page_not_found = bundle_path.is_none()
        && path.starts_with("/console/")
        && path != "/console/api"
        && !path.starts_with("/console/api/");
    if bundle_path.is_none() && !page_not_found {
        return Ok(None);
    }
    if method != Method::GET && method != Method::HEAD {
        return Err(Error::NotFound);
    }
    let asset = lookup(bundle_path.as_deref().unwrap_or("/console/404")).ok_or(Error::NotFound)?;
    let mut response = Response::new(Full::new(if method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from_static(asset.bytes)
    }));
    if page_not_found {
        *response.status_mut() = http::StatusCode::NOT_FOUND;
    }
    response.headers_mut().insert(
        "content-type",
        asset
            .content_type
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid console asset type".into()))?,
    );
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-cache"),
    );
    checked_security_headers(&mut response);
    Ok(Some(response))
}

/// Admin Console cluster operation command endpoint owned by [`console_operations_response`].
///
/// Session authentication, security-sync freshness, and the base `cluster:Snapshot` permission are
/// enforced by `ADMIN_ROUTES` via `gate_delegated_request`; the handler additionally enforces each
/// operation's node or device IAM action.
#[cfg(feature = "admin")]
pub(crate) const CONSOLE_OPERATIONS_PATH: &str = "/console/api/operations";

/// `POST /console/api/operations`: Admin Console cluster operation commands.
#[cfg(feature = "admin")]
pub(crate) async fn console_operations_response<B>(
    authority: &Authority,
    console: &dyn ConsoleUi,
    request: Request<B>,
    cookie: &str,
    csrf: &str,
) -> Result<Response<Full<Bytes>>>
where
    B: BodyExt<Data = Bytes> + Send + Sync + Unpin + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let (_, access) = authority
        .require_session_action(cookie, Some(csrf), "cluster:Snapshot", "*")
        .await?;
    let bytes = body(request).await?;
    if bytes.len() > 4096 {
        return Err(Error::InvalidArgument(
            "management request exceeds4KiB".into(),
        ));
    }
    let parsed: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid operation request".into()))?;
    let op_name = parsed["command"]["operation"].as_str().unwrap_or("");
    let (action, resource) = match op_name {
        "drain" => ("nodes:Drain", "arn:gamja:nodes:::node/*"),
        "approve" | "join" => ("nodes:Enroll", "arn:gamja:nodes:::node/*"),
        "grow" | "add" => ("devices:Add", "arn:gamja:devices:::device/*"),
        "replace" => ("devices:Replace", "arn:gamja:devices:::device/*"),
        "remove" => ("devices:Remove", "arn:gamja:devices:::device/*"),
        "format" => ("devices:Format", "arn:gamja:devices:::device/*"),
        _ => {
            return Err(Error::InvalidArgument(
                "unknown operation permission".into(),
            ));
        }
    };
    if !access.allows(action, resource) {
        return Err(Error::Unauthorized);
    }
    let value = console.command(bytes.to_vec()).await?;
    let mut response = json_no_store_response(value, 4096, "management reply exceeds4KiB")?;
    *response.status_mut() = http::StatusCode::ACCEPTED;
    Ok(response)
}
