mod lock;
mod propfind;

use super::{Destination, Scope, ScopeParams, WebdavOperation, body, path};
use crate::{Context, FileKind, State, filesystem, locking, response};
use auth::user::storage::{Binding, Node};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{Request, body::Incoming};
use lock::{acquire_mutation_locks, resolve_destination};
use model::{Error, Result};
use propfind::{authorize_source_request, root, validate_request_head};
use std::sync::{Arc, OnceLock, atomic::Ordering};

pub(crate) async fn handle(
    state: Arc<State>,
    request: Request<Incoming>,
    context: Context,
) -> Result<auth::webdav::Reply> {
    if state.closing.load(Ordering::Acquire) {
        return Ok(response(503, "DAV is draining"));
    }
    let permit = state
        .requests
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::ResourceExhausted("DAV requests busy".into()))?;
    let decoded = path::decode(request.uri().path())?;
    if let Some(early) = validate_request_head(&request)? {
        return Ok(early);
    }
    let auth = Arc::new(context);
    if decoded == "/dav" {
        return root(state, request, auth).await;
    }
    let relative = decoded.strip_prefix("/dav/").ok_or(Error::NotFound)?;
    let (share, path) = relative.split_once('/').unwrap_or((relative, ""));
    auth::user::storage::validate_path(path)?;
    if !auth.permissions.allows(share, "", "share") {
        return Ok(response(403, "share access denied"));
    }
    let config = state
        .files
        .shares()?
        .into_iter()
        .find(|s| s.id == share)
        .ok_or(Error::NotFound)?;
    let method = request.method().as_str().to_owned();
    let write = !matches!(method.as_str(), "OPTIONS" | "PROPFIND" | "GET" | "HEAD");
    if write && config.read_only {
        return Ok(response(403, "read-only share"));
    }
    let (binding, node, collection_epoch) = stat_source(&state, share, path, &method).await?;
    let directory = FileKind::of_opt(node.as_ref()).is_some_and(FileKind::is_dir);
    if let Some(early) = authorize_source_request(
        &auth,
        share,
        path,
        &method,
        node.as_ref(),
        request.headers(),
    ) {
        return Ok(early);
    }
    let destination = if matches!(method.as_str(), "COPY" | "MOVE") {
        let header = request
            .headers()
            .get("destination")
            .and_then(|v| v.to_str().ok())
            .ok_or(Error::InvalidArgument("Destination required".into()))?;
        match resolve_destination(&state, &auth, share, path, directory, header).await? {
            Ok(dest) => Some(dest),
            Err(early) => return Ok(early),
        }
    } else {
        None
    };
    let mutation = if write {
        acquire_mutation_locks(
            &state,
            share,
            path,
            &method,
            directory,
            destination.as_ref().map(|d| d.path.as_str()),
        )
        .await
    } else {
        body::Mutation {
            _tree: None,
            _paths: Vec::new(),
        }
    };
    let operation = build_operation(&method, request.headers(), destination, collection_epoch)?;
    let scope = Arc::new(Scope::new(ScopeParams {
        state: state.clone(),
        auth: auth.clone(),
        share: share.into(),
        binding: Arc::new(binding),
        source: path.into(),
        source_node: node,
        operation,
        mutation: Arc::new(mutation),
    }));
    let hold = body::Hold {
        scope: scope.clone(),
        _request: permit,
    };
    let request = body::validated(request, scope.clone(), state.config.max_file_bytes).await?;
    dispatch_dav_request(scope, hold, &auth.owner, share, request).await
}

fn build_operation(
    method: &str,
    headers: &http::HeaderMap,
    destination: Option<Destination>,
    collection_epoch: Option<u64>,
) -> Result<WebdavOperation> {
    match method {
        "GET" | "HEAD" => Ok(WebdavOperation::Read),
        "OPTIONS" | "PROPFIND" => Ok(WebdavOperation::Inspect),
        "PUT" => Ok(WebdavOperation::Put {
            content_type: headers
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .into(),
        }),
        "MKCOL" | "PROPPATCH" => Ok(WebdavOperation::Mutate),
        "DELETE" => Ok(WebdavOperation::Delete),
        "COPY" => Ok(WebdavOperation::Copy {
            destination: destination
                .ok_or(Error::InvalidArgument("Destination required".into()))?,
            collection_epoch,
            recursive: headers.get("depth").is_none_or(|v| v != "0"),
        }),
        "MOVE" => Ok(WebdavOperation::Move {
            destination: destination
                .ok_or(Error::InvalidArgument("Destination required".into()))?,
            collection_epoch,
        }),
        "LOCK" | "UNLOCK" => Ok(WebdavOperation::Lock),
        _ => Err(Error::InvalidArgument("unsupported DAV method".into())),
    }
}

async fn stat_source(
    state: &Arc<State>,
    share: &str,
    path: &str,
    method: &str,
) -> Result<(Binding, Option<Node>, Option<u64>)> {
    let files = state.files.clone();
    let s = share.to_owned();
    let p = path.to_owned();
    let method_copy = method.to_owned();
    state
        .work(move || {
            let b = files.bind(&s)?;
            let n = match files.stat(&s, &p) {
                Ok(n) => Some(n),
                Err(Error::NotFound) => None,
                Err(e) => return Err(e),
            };
            let epoch = if FileKind::of_opt(n.as_ref()).is_some_and(FileKind::is_dir)
                && matches!(method_copy.as_str(), "COPY" | "MOVE")
            {
                let collections = files.as_collection().ok_or(Error::InvalidArgument(
                    "collection transactions unsupported".into(),
                ))?;
                Some(collections.tree_epoch(&s)?)
            } else {
                None
            };
            Ok((b, n, epoch))
        })
        .await
}

async fn dispatch_dav_request(
    scope: Arc<Scope>,
    hold: body::Hold,
    owner: &str,
    share: &str,
    request: Request<http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>>,
) -> Result<auth::webdav::Reply> {
    let mount = format!("/dav/{share}");
    static DAV_METHODS: OnceLock<std::result::Result<dav_server::DavMethodSet, ()>> =
        OnceLock::new();
    let methods = (*DAV_METHODS.get_or_init(|| {
        dav_server::DavMethodSet::from_vec(vec![
            "OPTIONS",
            "PROPFIND",
            "PROPPATCH",
            "GET",
            "HEAD",
            "PUT",
            "MKCOL",
            "DELETE",
            "COPY",
            "MOVE",
            "LOCK",
            "UNLOCK",
        ])
        .map_err(|_| ())
    }))
    .map_err(|()| model::Error::backend_message("invalid static DAV method set"))?;
    let handler = dav_server::DavHandler::builder()
        .methods(methods)
        .strip_prefix(mount)
        .filesystem(Box::new(filesystem::Files(scope.clone())))
        .locksystem(Box::new(locking::Locks::new(scope.clone())))
        .principal(owner.to_owned())
        .hide_symlinks(true)
        .allow_infinity_depth(false)
        .autoindex(false)
        .read_buf_size(512 * 1024)
        .build_handler();
    let method = request.method().clone();
    let conditional = is_conditional(request.headers());
    let mut r = handler.handle(request).await;
    if let Some(kind) = scope.conflict() {
        *r.status_mut() = conflict_status(kind, &method, conditional, r.status());
    }
    r.headers_mut().insert(
        "content-security-policy",
        http::HeaderValue::from_static(
            "sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    if scope.operation().is_read_attachment() {
        r.headers_mut().insert(
            "content-disposition",
            http::HeaderValue::from_static("attachment"),
        );
    }
    r.headers_mut()
        .insert("dav", http::HeaderValue::from_static("1, 2"));
    r.headers_mut()
        .insert("cache-control", http::HeaderValue::from_static("no-store"));
    r.headers_mut().insert(
        "x-content-type-options",
        http::HeaderValue::from_static("nosniff"),
    );
    Ok(r.map(|inner| {
        body::Held {
            inner: Box::pin(inner),
            _hold: hold,
        }
        .boxed_unsync()
    }))
}

/// Whether the client made the request conditional on the target's current state, so a
/// conflict found at commit time is a failed precondition (`412`) rather than a state clash.
fn is_conditional(headers: &http::HeaderMap) -> bool {
    ["if", "if-match", "if-none-match", "if-unmodified-since"]
        .iter()
        .any(|name| headers.contains_key(*name))
        || headers
            .get("overwrite")
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"f"))
}

/// Final status for a request whose filesystem commit reported a conflict.
///
/// Only a request that stated a precondition gets `412`: a non-empty directory is a `409`
/// state clash whatever the headers say, an unconditional lost race (`Stale`, other
/// conflicts) is `409`, and an existing name without a precondition keeps the status
/// `dav-server` chose for the method (`405` for `MKCOL`, `412` for `PUT If-None-Match: *`).
fn conflict_status(
    kind: super::ConflictKind,
    method: &http::Method,
    conditional: bool,
    status: http::StatusCode,
) -> http::StatusCode {
    use super::ConflictKind;
    if status.is_success() {
        return status;
    }
    match kind {
        ConflictKind::NotEmpty => http::StatusCode::CONFLICT,
        ConflictKind::Exists if method.as_str() == "MKCOL" => status,
        _ if conditional => http::StatusCode::PRECONDITION_FAILED,
        ConflictKind::Exists => status,
        ConflictKind::Stale | ConflictKind::Other => http::StatusCode::CONFLICT,
    }
}

#[cfg(test)]
mod tests {
    use super::{conflict_status, is_conditional};
    use crate::request::ConflictKind;
    use http::{HeaderMap, HeaderValue, Method, StatusCode};
    use model::Error;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_static(value));
        }
        map
    }

    #[test]
    fn only_stated_preconditions_make_a_request_conditional() {
        assert!(!is_conditional(&headers(&[])));
        assert!(!is_conditional(&headers(&[("overwrite", "T")])));
        for pair in [
            ("if", "(<urn:x>)"),
            ("if-match", "\"e\""),
            ("if-none-match", "*"),
            ("if-unmodified-since", "Mon, 01 Jan 2024 00:00:00 GMT"),
            ("overwrite", "F"),
            ("overwrite", "f"),
        ] {
            assert!(is_conditional(&headers(&[pair])), "{pair:?}");
        }
    }

    #[test]
    fn conflict_kind_follows_the_files_sentinel_codec() {
        use contracts::files::FilesError;
        assert_eq!(
            ConflictKind::of(&Error::from(FilesError::Exists)),
            Some(ConflictKind::Exists)
        );
        assert_eq!(
            ConflictKind::of(&Error::from(FilesError::NotEmpty)),
            Some(ConflictKind::NotEmpty)
        );
        assert_eq!(
            ConflictKind::of(&Error::from(FilesError::Stale)),
            Some(ConflictKind::Stale)
        );
        assert_eq!(
            ConflictKind::of(&Error::conflict("epoch moved")),
            Some(ConflictKind::Other)
        );
        assert_eq!(ConflictKind::of(&Error::NotFound), None);
    }

    #[test]
    fn unconditional_lost_race_is_a_conflict_not_a_failed_precondition() {
        let put = Method::PUT;
        for kind in [ConflictKind::Stale, ConflictKind::Other] {
            assert_eq!(
                conflict_status(kind, &put, false, StatusCode::METHOD_NOT_ALLOWED),
                StatusCode::CONFLICT
            );
            assert_eq!(
                conflict_status(kind, &put, true, StatusCode::METHOD_NOT_ALLOWED),
                StatusCode::PRECONDITION_FAILED
            );
        }
    }

    #[test]
    fn mkcol_on_an_existing_collection_keeps_method_not_allowed() {
        let mkcol = Method::from_bytes(b"MKCOL").unwrap();
        for conditional in [false, true] {
            assert_eq!(
                conflict_status(
                    ConflictKind::Exists,
                    &mkcol,
                    conditional,
                    StatusCode::METHOD_NOT_ALLOWED
                ),
                StatusCode::METHOD_NOT_ALLOWED
            );
        }
    }

    #[test]
    fn existing_name_is_412_only_under_a_precondition() {
        let copy = Method::from_bytes(b"COPY").unwrap();
        assert_eq!(
            conflict_status(ConflictKind::Exists, &copy, true, StatusCode::CONFLICT),
            StatusCode::PRECONDITION_FAILED
        );
        assert_eq!(
            conflict_status(ConflictKind::Exists, &copy, false, StatusCode::CONFLICT),
            StatusCode::CONFLICT
        );
        assert_eq!(
            conflict_status(
                ConflictKind::Exists,
                &Method::PUT,
                true,
                StatusCode::PRECONDITION_FAILED
            ),
            StatusCode::PRECONDITION_FAILED
        );
    }

    #[test]
    fn non_empty_directory_is_always_a_conflict() {
        for conditional in [false, true] {
            assert_eq!(
                conflict_status(
                    ConflictKind::NotEmpty,
                    &Method::DELETE,
                    conditional,
                    StatusCode::METHOD_NOT_ALLOWED
                ),
                StatusCode::CONFLICT
            );
        }
    }

    #[test]
    fn a_successful_response_is_never_rewritten() {
        assert_eq!(
            conflict_status(ConflictKind::Stale, &Method::PUT, true, StatusCode::CREATED),
            StatusCode::CREATED
        );
    }
}
