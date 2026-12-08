//! Console UI trait, static dashboard asset serving, and `/console/api/operations` handler.

use auth::{
    Authority,
    http::wire::{body, checked_security_headers, json_no_store_response, text},
};
use bytes::Bytes;
pub use contracts::console::{ConsoleAsset, ConsoleUi};
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full};
use model::{Error, Result};

pub(super) fn console_static_response(
    console: &dyn ConsoleUi,
    method: &Method,
    path: &str,
) -> Result<Option<Response<Full<Bytes>>>> {
    if method == Method::GET && (path == "/" || path == "/console") {
        let mut response = text(303, "");
        response.headers_mut().insert(
            http::header::LOCATION,
            http::HeaderValue::from_static("/console/"),
        );
        return Ok(Some(response));
    }
    if method == Method::GET && path == "/console/user" {
        let mut response = text(303, "");
        response.headers_mut().insert(
            http::header::LOCATION,
            http::HeaderValue::from_static("/console/user/"),
        );
        return Ok(Some(response));
    }
    let is_console_shell_or_asset = path == "/console/"
        || path.starts_with("/console/assets/")
        || path == "/console/user/"
        || path.starts_with("/console/user/assets/");
    let page_not_found = path.starts_with("/console/")
        && !is_console_shell_or_asset
        && path != "/console/assets"
        && path != "/console/user/assets"
        && path != "/console/api"
        && !path.starts_with("/console/api/");
    if !is_console_shell_or_asset && !page_not_found {
        return Ok(None);
    }
    if method != Method::GET && method != Method::HEAD {
        return Err(Error::NotFound);
    }
    let asset = console
        .asset(if page_not_found { "/console/404" } else { path })
        .ok_or(Error::NotFound)?;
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

pub(super) async fn console_operations_response<B>(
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
