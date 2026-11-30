mod body;
pub(crate) mod path;
use super::*;
use auth::user::storage::{Binding, Node};
use hyper::{Request, body::Incoming};
use model::MutexExt;
use std::sync::atomic::AtomicBool;
pub(crate) struct Scope {
    pub state: Arc<State>,
    pub auth: Arc<Context>,
    pub share: String,
    pub binding: Arc<Binding>,
    pub cancel: Arc<AtomicBool>,
    pub body_complete: Arc<AtomicBool>,
    pub put: bool,
    pub content_type: String,
    pub source: String,
    pub source_node: Option<Node>,
    pub collection_epoch: Option<u64>,
    pub recursive: bool,
    pub collection_done: AtomicBool,
    pub destination: Option<(String, Option<Node>)>,
    pub method: String,
    pub conflict: Arc<AtomicBool>,
    pub _mutation: Arc<body::Mutation>,
    pub published: std::sync::Mutex<Option<Node>>,
}
impl Scope {
    pub fn published_node(&self) -> Option<Node> {
        self.published.lock_or_recover().clone()
    }
    pub fn set_published(&self, node: Node) {
        *self.published.lock_or_recover() = Some(node);
    }
    pub fn allowed(&self, path: &str, action: &str) -> bool {
        self.auth.permissions.allows(&self.share, path, action)
    }
    pub fn check(&self, path: &str, action: &str) -> Result<()> {
        if !self.allowed(path, action) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
pub(super) async fn handle(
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
        .shares()
        .into_iter()
        .find(|s| s.id == share)
        .ok_or(Error::NotFound)?;
    let method = request.method().as_str().to_owned();
    let write = !matches!(method.as_str(), "OPTIONS" | "PROPFIND" | "GET" | "HEAD");
    if write && config.read_only {
        return Ok(response(403, "read-only share"));
    }
    let (binding, node, collection_epoch) = stat_source(&state, share, path, &method).await?;
    let directory = node.as_ref().is_some_and(|n| n.kind == "directory");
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
            .ok_or(Error::InvalidArgument("Destination required"))?;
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
            destination.as_ref().map(|(d, _)| d.as_str()),
        )
        .await
    } else {
        body::Mutation {
            _tree: None,
            _paths: Vec::new(),
        }
    };
    let complete = Arc::new(AtomicBool::new(false));
    let scope = Arc::new(Scope {
        state: state.clone(),
        auth: auth.clone(),
        share: share.into(),
        binding: Arc::new(binding),
        cancel: Arc::new(AtomicBool::new(false)),
        body_complete: complete.clone(),
        put: method == "PUT",
        content_type: request
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .into(),
        source: path.into(),
        source_node: node,
        collection_epoch,
        recursive: request.headers().get("depth").is_none_or(|v| v != "0"),
        collection_done: AtomicBool::new(false),
        destination,
        method,
        conflict: Arc::new(AtomicBool::new(false)),
        _mutation: Arc::new(mutation),
        published: std::sync::Mutex::new(None),
    });
    let hold = body::Hold {
        scope: scope.clone(),
        _request: permit,
    };
    let request =
        body::validated(request, complete, scope.put, state.config.max_file_bytes).await?;
    dispatch_dav_request(scope, hold, &auth.owner, share, request).await
}

fn validate_request_head(request: &Request<Incoming>) -> Result<Option<auth::webdav::Reply>> {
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
            let epoch = if n.as_ref().is_some_and(|n| n.kind == "directory")
                && matches!(method_copy.as_str(), "COPY" | "MOVE")
            {
                let collections = files.as_collection().ok_or(Error::InvalidArgument(
                    "collection transactions unsupported",
                ))?;
                Some(collections.tree_epoch(&s)?)
            } else {
                None
            };
            Ok((b, n, epoch))
        })
        .await
}

fn authorize_source_request(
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

async fn resolve_destination(
    state: &Arc<State>,
    auth: &Context,
    share: &str,
    path: &str,
    directory: bool,
    header: &str,
) -> Result<std::result::Result<(String, Option<Node>), auth::webdav::Reply>> {
    let dest = if header.starts_with('/') {
        path::decode(header)?
    } else {
        let u =
            url::Url::parse(header).map_err(|_| Error::InvalidArgument("invalid Destination"))?;
        if u.origin().ascii_serialization() != auth.origin
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Ok(Err(response(
                502,
                "Destination must use the same DAV origin",
            )));
        }
        path::decode(u.path())?
    };
    let mount = format!("/dav/{share}/");
    let Some(dest) = dest
        .strip_prefix(&mount)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        return Ok(Err(response(502, "COPY/MOVE must stay in one share")));
    };
    auth::user::storage::validate_path(&dest)?;
    if !auth.permissions.allows(share, &dest, "put")
        || (directory && !auth.permissions.subtree(share, &dest, &["put", "mkdir"]))
    {
        return Ok(Err(response(403, "destination access denied")));
    }
    let f = state.files.clone();
    let s = share.to_owned();
    let d = dest.clone();
    let existing = state
        .work(move || match f.stat(&s, &d) {
            Ok(n) => Ok(Some(n)),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(e),
        })
        .await?;
    if existing
        .as_ref()
        .is_some_and(|n| n.kind == "symlink" || (n.kind == "directory") != directory)
    {
        return Ok(Err(response(409, "source and destination kinds differ")));
    }
    if existing.as_ref().is_some_and(|n| n.kind == "directory")
        && (!auth.permissions.subtree(share, &dest, &["delete"])
            || !auth.permissions.allows(share, &dest, "delete"))
    {
        return Ok(Err(response(
            403,
            "collection overwrite requires destination subtree delete access",
        )));
    }
    if directory && (path.starts_with(&format!("{dest}/")) || path == dest) {
        return Ok(Err(response(
            403,
            "destination cannot contain the source collection",
        )));
    }
    Ok(Ok((dest, existing)))
}

async fn acquire_mutation_locks(
    state: &State,
    share: &str,
    path: &str,
    method: &str,
    directory: bool,
    destination: Option<&str>,
) -> body::Mutation {
    let collection = directory && matches!(method, "DELETE" | "COPY" | "MOVE" | "LOCK");
    let tree = if collection {
        body::TreeGuard::Write {
            _guard: state.operations.clone().write_owned().await,
        }
    } else {
        body::TreeGuard::Read {
            _guard: state.operations.clone().read_owned().await,
        }
    };
    let shard = |target_path: &str| {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        share.hash(&mut h);
        target_path.hash(&mut h);
        h.finish() as usize % 64
    };
    let mut indices = vec![shard(path)];
    if let Some(target) = destination {
        indices.push(shard(target));
    }
    indices.sort_unstable();
    indices.dedup();
    let mut held_paths = Vec::with_capacity(indices.len());
    for index in indices {
        held_paths.push(state.paths[index].clone().lock_owned().await);
    }
    body::Mutation {
        _tree: Some(tree),
        _paths: held_paths,
    }
}

async fn dispatch_dav_request(
    scope: Arc<Scope>,
    hold: body::Hold,
    owner: &str,
    share: &str,
    request: Request<http_body_util::combinators::UnsyncBoxBody<Bytes, std::io::Error>>,
) -> Result<auth::webdav::Reply> {
    let mount = format!("/dav/{share}");
    let methods = dav_server::DavMethodSet::from_vec(vec![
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
    .map_err(|_| Error::InvalidArgument("invalid DAV method configuration"))?;
    let handler = dav_server::DavHandler::builder()
        .methods(methods)
        .strip_prefix(mount)
        .filesystem(Box::new(filesystem::Files(scope.clone())))
        .locksystem(Box::new(locking::Locks::new(scope.clone())))
        .principal(owner.to_owned())
        .hide_symlinks(true)
        .allow_infinity_depth(false)
        .autoindex(false)
        .read_buf_size(64 * 1024)
        .build_handler();
    let mut r = handler.handle(request).await;
    if scope.conflict.load(Ordering::Acquire) && !r.status().is_success() {
        *r.status_mut() = http::StatusCode::PRECONDITION_FAILED;
    }
    r.headers_mut().insert(
        "content-security-policy",
        http::HeaderValue::from_static(
            "sandbox; default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    if matches!(scope.method.as_str(), "GET" | "HEAD") {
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
async fn root(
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
                xml.push_str(&format!("<D:response><D:href>/dav{}/</D:href><D:propstat><D:prop><D:displayname>{}</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",path::url(&id).trim_end_matches('/'),path::xml(&name)));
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

#[cfg(test)]
pub(crate) fn test_scope(state: Arc<State>, owner: &str) -> Arc<Scope> {
    struct All;
    impl auth::webdav::Permissions for All {
        fn allows(&self, _: &str, _: &str, _: &str) -> bool {
            true
        }
        fn subtree(&self, _: &str, _: &str, _: &[&str]) -> bool {
            true
        }
    }
    Arc::new(Scope {
        state,
        auth: Arc::new(Context {
            owner: owner.into(),
            origin: "https://storage.test".into(),
            permissions: Arc::new(All),
            admission: Arc::new(Semaphore::new(8)).try_acquire_owned().unwrap(),
        }),
        share: "test".into(),
        binding: Arc::new(Binding {
            id: "1".into(),
            lease: Arc::new(()),
        }),
        cancel: Arc::new(AtomicBool::new(false)),
        body_complete: Arc::new(AtomicBool::new(true)),
        put: false,
        content_type: "application/octet-stream".into(),
        source: String::new(),
        source_node: None,
        collection_epoch: None,
        recursive: true,
        collection_done: AtomicBool::new(false),
        destination: None,
        method: "LOCK".into(),
        conflict: Arc::new(AtomicBool::new(false)),
        published: std::sync::Mutex::new(None),
        _mutation: Arc::new(body::Mutation {
            _tree: None,
            _paths: Vec::new(),
        }),
    })
}
