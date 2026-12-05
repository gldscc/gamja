//! WebDAV head validation, source authorization, and `/dav` root `OPTIONS`/`PROPFIND` responses.

use crate::{Context, State, request::path, response};
use auth::user::storage::Node;
use bytes::Bytes;
use hyper::{Request, body::Incoming};
use model::Result;
use std::sync::Arc;

pub(super) fn validate_request_head(
    request: &Request<Incoming>,
) -> Result<Option<auth::webdav::Reply>> {
    if request.uri().query().is_some() {
        return Ok(Some(response(400, "DAV query parameters are unsupported")));
    }
    if !matches!(
        request.method().as_str(),
        "OPTIONS"
            | "PROPFIND"
            | "PROPPATCH"
            | "GET"
            | "HEAD"
            | "PUT"
            | "MKCOL"
            | "DELETE"
            | "COPY"
            | "MOVE"
            | "LOCK"
            | "UNLOCK"
    ) {
        return Ok(Some(response(405, "unsupported DAV method")));
    }
    if request.method().as_str() == "PROPFIND"
        && request
            .headers()
            .get("depth")
            .and_then(|v| v.to_str().ok())
            .is_none_or(|v| !matches!(v, "0" | "1"))
    {
        let mut r = response(
            403,
            r#"<?xml version="1.0"?><D:error xmlns:D="DAV:"><D:propfind-finite-depth/></D:error>"#,
        );
        r.headers_mut().insert(
            "content-type",
            http::HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        return Ok(Some(r));
    }
    Ok(None)
}

pub(super) fn authorize_source_request(
    auth: &Context,
    share: &str,
    path: &str,
    method: &str,
    node: Option<&Node>,
    headers: &http::HeaderMap,
) -> Option<auth::webdav::Reply> {
    let directory = node.is_some_and(|n| n.kind == "directory");
    let path_action = if directory && !path.is_empty() {
        format!("{path}/")
    } else {
        path.to_owned()
    };
    let action = match method {
        "GET" | "HEAD" => "get",
        "PROPFIND" => {
            if directory {
                "list"
            } else {
                "get"
            }
        }
        "OPTIONS" => "share",
        "MKCOL" => "mkdir",
        "DELETE" | "MOVE" => "delete",
        "COPY" => "get",
        _ => "put",
    };
    if !auth.permissions.allows(
        share,
        if action == "list" { &path_action } else { path },
        action,
    ) {
        return Some(response(403, "resource access denied"));
    }
    if node.is_some_and(|n| n.kind == "symlink") {
        return Some(response(403, "symlinks are not exposed over DAV"));
    }
    if path.is_empty() && matches!(method, "PUT" | "DELETE" | "MOVE" | "MKCOL" | "COPY") {
        return Some(response(403, "share roots are managed through the catalog"));
    }
    if directory && matches!(method, "MOVE" | "DELETE" | "COPY") {
        let actions = if method == "COPY" {
            &["get", "list"][..]
        } else {
            &["delete"][..]
        };
        if !auth.permissions.subtree(share, path, actions) {
            return Some(response(
                403,
                "operation requires access to the entire subtree",
            ));
        }
    }
    if method == "LOCK"
        && directory
        && headers.get("depth").is_none_or(|v| v != "0")
        && !auth.permissions.subtree(share, path, &["put"])
    {
        return Some(response(403, "deep lock requires subtree write access"));
    }
    None
}

pub(super) async fn root(
    state: Arc<State>,
    request: Request<Incoming>,
    auth: Arc<Context>,
) -> Result<auth::webdav::Reply> {
    match request.method().as_str() {
        "OPTIONS" => {
            let mut r = response(200, Bytes::new());
            r.headers_mut()
                .insert("dav", http::HeaderValue::from_static("1, 2"));
            r.headers_mut()
                .insert("allow", http::HeaderValue::from_static("OPTIONS, PROPFIND"));
            Ok(r)
        }
        "PROPFIND" => {
            if request
                .headers()
                .get("depth")
                .is_some_and(|v| v != "0" && v != "1")
            {
                return Ok(response(403, "infinite depth is disabled"));
            }
            let depth = request.headers().get("depth").is_none_or(|v| v != "0");
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">",
            );
            for (id, name) in std::iter::once((String::new(), "Shares".into())).chain(
                state
                    .files
                    .shares()
                    .into_iter()
                    .filter(|s| depth && auth.permissions.allows(&s.id, "", "share"))
                    .map(|s| (s.id, s.name)),
            ) {
                xml.push_str(&format!(
                    "<D:response><D:href>/dav{}/</D:href><D:propstat><D:prop><D:displayname>{}</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                    path::url(&id).trim_end_matches('/'),
                    model::encoding::xml_escape(&name)
                ));
            }
            xml.push_str("</D:multistatus>");
            let mut r = response(207, xml);
            r.headers_mut().insert(
                "content-type",
                http::HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            Ok(r)
        }
        _ => Ok(response(405, "mount an individual share under /dav/SHARE/")),
    }
}
