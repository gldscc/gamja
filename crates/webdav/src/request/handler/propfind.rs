//! WebDAV head validation, source authorization, and `/dav` root `OPTIONS`/`PROPFIND` responses.

use super::{MethodDescriptor, RootOperation, root_allow};
use crate::{Context, FileKind, State, request::path, response};
use auth::user::storage::Node;
use bytes::Bytes;
use dav_server::DavMethod;
use hyper::{Request, body::Incoming};
use model::Result;
use std::sync::Arc;

pub(super) enum HeadValidation {
    Admit(&'static MethodDescriptor),
    Reject(auth::webdav::Reply),
}

pub(super) fn validate_request_head<B>(request: &Request<B>) -> HeadValidation {
    if request.uri().query().is_some() {
        return HeadValidation::Reject(response(400, "DAV query parameters are unsupported"));
    }
    let Some(method) = MethodDescriptor::lookup(request.method()) else {
        return HeadValidation::Reject(response(405, "unsupported DAV method"));
    };
    if method.dav == DavMethod::PropFind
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
        return HeadValidation::Reject(r);
    }
    HeadValidation::Admit(method)
}

pub(super) fn authorize_source_request(
    auth: &Context,
    share: &str,
    path: &str,
    method: DavMethod,
    node: Option<&Node>,
    headers: &http::HeaderMap,
) -> Option<auth::webdav::Reply> {
    let source_kind = FileKind::of_opt(node);
    let directory = source_kind.is_some_and(FileKind::is_dir);
    let actions: &[&str] = match method {
        DavMethod::Get | DavMethod::Head => &["get"],
        DavMethod::PropFind => &[source_kind.unwrap_or(FileKind::File).read_action()],
        DavMethod::Options => &["share"],
        DavMethod::MkCol => &["mkdir"],
        DavMethod::Delete => &["delete"],
        DavMethod::Move => auth::user::FILE_MOVE_SOURCE_ACTIONS,
        DavMethod::Copy => &["get"],
        _ => &["put"],
    };
    for &action in actions {
        let auth_path = if action == "list" {
            FileKind::Directory.resource_path(path)
        } else {
            path.to_owned()
        };
        if !auth.permissions.allows(share, &auth_path, action) {
            return Some(response(403, "resource access denied"));
        }
    }
    if source_kind.is_some_and(FileKind::is_symlink) {
        return Some(response(403, "symlinks are not exposed over DAV"));
    }
    if path.is_empty()
        && matches!(
            method,
            DavMethod::Put
                | DavMethod::Delete
                | DavMethod::Move
                | DavMethod::MkCol
                | DavMethod::Copy
        )
    {
        return Some(response(403, "share roots are managed through the catalog"));
    }
    if directory
        && matches!(
            method,
            DavMethod::Move | DavMethod::Delete | DavMethod::Copy
        )
    {
        let subtree_actions = match method {
            DavMethod::Copy => &["get", "list"][..],
            DavMethod::Move => auth::user::FILE_MOVE_SUBTREE_ACTIONS,
            _ => &["delete"][..],
        };
        if !auth.permissions.subtree(share, path, subtree_actions) {
            return Some(response(
                403,
                "operation requires access to the entire subtree",
            ));
        }
    }
    if method == DavMethod::Lock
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
    operation: Option<RootOperation>,
) -> Result<auth::webdav::Reply> {
    match operation {
        Some(RootOperation::Options) => {
            let mut r = response(200, Bytes::new());
            r.headers_mut()
                .insert("dav", http::HeaderValue::from_static("1, 2"));
            r.headers_mut().insert("allow", root_allow()?);
            Ok(r)
        }
        Some(RootOperation::PropFind) => {
            if request
                .headers()
                .get("depth")
                .is_some_and(|v| v != "0" && v != "1")
            {
                return Ok(response(403, "infinite depth is disabled"));
            }
            let depth = request.headers().get("depth").is_none_or(|v| v != "0");
            let shares = if depth {
                state.files.shares()?
            } else {
                Vec::new()
            };
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">",
            );
            for (id, name) in std::iter::once((String::new(), "Shares".into())).chain(
                shares
                    .into_iter()
                    .filter(|s| auth.permissions.allows(&s.id, "", "share"))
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
        None => Ok(response(405, "mount an individual share under /dav/SHARE/")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::Error;
    use std::collections::BTreeSet;
    use tokio::sync::Semaphore;

    struct StaticPermissions {
        allowed: BTreeSet<(String, String, String)>,
        subtrees: BTreeSet<(String, String, String)>,
    }

    impl auth::webdav::Permissions for StaticPermissions {
        fn allows(&self, share: &str, path: &str, action: &str) -> bool {
            self.allowed
                .contains(&(share.into(), path.into(), action.into()))
        }

        fn subtree(&self, share: &str, path: &str, actions: &[&str]) -> bool {
            actions.iter().all(|action| {
                self.subtrees
                    .contains(&(share.into(), path.into(), (*action).into()))
            })
        }
    }

    fn context(allowed: &[(&str, &str, &str)], subtrees: &[(&str, &str, &str)]) -> Context {
        let sem = Arc::new(Semaphore::new(1));
        Context {
            owner: "tester".into(),
            origin: "http://127.0.0.1".into(),
            permissions: Arc::new(StaticPermissions {
                allowed: allowed
                    .iter()
                    .map(|(s, p, a)| ((*s).into(), (*p).into(), (*a).into()))
                    .collect(),
                subtrees: subtrees
                    .iter()
                    .map(|(s, p, a)| ((*s).into(), (*p).into(), (*a).into()))
                    .collect(),
            }),
            admission: sem.try_acquire_owned().unwrap(),
        }
    }

    fn node(kind: &str) -> Node {
        Node {
            name: "secret.txt".into(),
            kind: kind.into(),
            size: 10,
            modified_unix_seconds: 1,
            mode: 0o644,
            uid: 0,
            gid: 0,
            version: "v1".into(),
        }
    }

    #[test]
    fn move_file_requires_source_read_and_delete() {
        let headers = http::HeaderMap::new();
        let file = node("file");

        let delete_only = context(&[("s1", "private/secret.txt", "delete")], &[]);
        let denied = authorize_source_request(
            &delete_only,
            "s1",
            "private/secret.txt",
            DavMethod::Move,
            Some(&file),
            &headers,
        );
        assert_eq!(denied.unwrap().status(), http::StatusCode::FORBIDDEN);

        let read_only = context(&[("s1", "private/secret.txt", "get")], &[]);
        let denied = authorize_source_request(
            &read_only,
            "s1",
            "private/secret.txt",
            DavMethod::Move,
            Some(&file),
            &headers,
        );
        assert_eq!(denied.unwrap().status(), http::StatusCode::FORBIDDEN);

        let read_and_delete = context(
            &[
                ("s1", "private/secret.txt", "get"),
                ("s1", "private/secret.txt", "delete"),
            ],
            &[],
        );
        assert!(
            authorize_source_request(
                &read_and_delete,
                "s1",
                "private/secret.txt",
                DavMethod::Move,
                Some(&file),
                &headers,
            )
            .is_none()
        );
    }

    #[test]
    fn move_directory_requires_subtree_read_list_and_delete() {
        let headers = http::HeaderMap::new();
        let dir = node("directory");

        let missing_subtree_read = context(
            &[("s1", "private", "get"), ("s1", "private", "delete")],
            &[("s1", "private", "delete"), ("s1", "private", "list")],
        );
        let denied = authorize_source_request(
            &missing_subtree_read,
            "s1",
            "private",
            DavMethod::Move,
            Some(&dir),
            &headers,
        );
        assert_eq!(denied.unwrap().status(), http::StatusCode::FORBIDDEN);

        let full_subtree = context(
            &[("s1", "private", "get"), ("s1", "private", "delete")],
            &[
                ("s1", "private", "get"),
                ("s1", "private", "list"),
                ("s1", "private", "delete"),
            ],
        );
        assert!(
            authorize_source_request(
                &full_subtree,
                "s1",
                "private",
                DavMethod::Move,
                Some(&dir),
                &headers,
            )
            .is_none()
        );
    }

    struct StubStorage {
        shares: Result<Vec<auth::user::storage::Share>>,
    }

    impl auth::user::storage::Storage for StubStorage {
        fn shares(&self) -> Result<Vec<auth::user::storage::Share>> {
            self.shares.as_ref().cloned().map_err(Error::duplicate)
        }
        fn list(
            &self,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: usize,
        ) -> Result<auth::user::storage::Directory> {
            Err(Error::NotFound)
        }
        fn stat(&self, _: &str, path: &str) -> Result<Node> {
            match path {
                "file" => Ok(node("file")),
                "directory" => Ok(node("directory")),
                _ => Err(Error::NotFound),
            }
        }
        fn download(&self, _: &str, _: &str, _: &str, _: &mut dyn std::io::Write) -> Result<()> {
            Err(Error::NotFound)
        }
        fn upload(&self, _: &str, _: &str, _: &mut dyn std::io::Read) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn replace(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &mut dyn std::io::Read,
            _: &str,
        ) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn mkdir(&self, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
        fn copy(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn move_item(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &std::sync::atomic::AtomicBool,
        ) -> Result<auth::user::storage::MoveOutcome> {
            Err(Error::NotFound)
        }
    }

    struct MemIo {
        input: Vec<u8>,
        pos: usize,
        output: Vec<u8>,
    }

    impl hyper::rt::Read for MemIo {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            mut buf: hyper::rt::ReadBufCursor<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let remaining = &self.input[self.pos..];
            if remaining.is_empty() {
                return std::task::Poll::Pending;
            }
            let count = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..count]);
            self.pos += count;
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl hyper::rt::Write for MemIo {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.output.extend_from_slice(buf);
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn run_handle(
        storage: StubStorage,
        raw_request: &str,
        allowed: &[(&str, &str, &str)],
    ) -> Result<auth::webdav::Reply> {
        let mem = Arc::new(contracts::test_support::MemTable::default());
        let tables = contracts::table::PlatformTableClient::new(Arc::clone(&mem) as _, mem);
        let gw = crate::Gateway::new(Arc::new(storage), tables, crate::Config::default()).unwrap();
        let state = gw.0;
        let outcome = Arc::new(parking_lot::Mutex::new(None));
        let out_slot = Arc::clone(&outcome);
        let allowed_owned: Vec<(String, String, String)> = allowed
            .iter()
            .map(|(s, p, a)| ((*s).into(), (*p).into(), (*a).into()))
            .collect();
        let io = MemIo {
            input: raw_request.as_bytes().to_vec(),
            pos: 0,
            output: Vec::new(),
        };
        let service = hyper::service::service_fn(move |req: Request<Incoming>| {
            let state = Arc::clone(&state);
            let out_slot = Arc::clone(&out_slot);
            let allowed_refs: Vec<(&str, &str, &str)> = allowed_owned
                .iter()
                .map(|(s, p, a)| (s.as_str(), p.as_str(), a.as_str()))
                .collect();
            let ctx = context(&allowed_refs, &[]);
            async move {
                let res = super::super::handle(state, req, ctx).await;
                *out_slot.lock() = Some(res);
                Ok::<_, std::convert::Infallible>(response(200, Bytes::new()))
            }
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await
            .expect("serve_connection should succeed");
        outcome
            .lock()
            .take()
            .expect("handler should be invoked once")
    }

    #[tokio::test]
    async fn virtual_root_only_admits_options_and_propfind() {
        use http_body_util::BodyExt;

        let unavailable = || StubStorage {
            shares: Err(Error::backend_message("catalog down")),
        };
        let options = run_handle(
            unavailable(),
            "OPTIONS /dav HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            &[],
        )
        .await
        .unwrap();
        assert_eq!(options.status(), http::StatusCode::OK);
        assert_eq!(options.headers()["allow"], "OPTIONS, PROPFIND");
        assert_eq!(options.headers()["dav"], "1, 2");

        let propfind = run_handle(
            unavailable(),
            "PROPFIND /dav HTTP/1.1\r\nHost: localhost\r\nDepth: 0\r\nConnection: close\r\n\r\n",
            &[],
        )
        .await
        .unwrap();
        assert_eq!(propfind.status(), http::StatusCode::MULTI_STATUS);

        for descriptor in super::super::METHOD_DESCRIPTORS
            .iter()
            .filter(|descriptor| descriptor.root.is_none())
        {
            let raw = format!(
                "{} /dav HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                descriptor.name
            );
            let reply = run_handle(unavailable(), &raw, &[]).await.unwrap();
            assert_eq!(
                reply.status(),
                http::StatusCode::METHOD_NOT_ALLOWED,
                "{}",
                descriptor.name
            );
            assert!(!reply.headers().contains_key("allow"));
            assert_eq!(
                reply
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .as_ref(),
                b"mount an individual share under /dav/SHARE/"
            );
        }
        for path in ["/dav", "/dav/docs/file"] {
            let raw =
                format!("PATCH {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let reply = run_handle(unavailable(), &raw, &[]).await.unwrap();
            assert_eq!(reply.status(), http::StatusCode::METHOD_NOT_ALLOWED);
            assert!(!reply.headers().contains_key("allow"));
            assert_eq!(
                reply
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .as_ref(),
                b"unsupported DAV method"
            );
        }
    }

    #[test]
    fn head_validation_retains_query_precedence_and_finite_depth() {
        let query = Request::builder()
            .method("PATCH")
            .uri("/dav?x=1")
            .body(())
            .unwrap();
        let HeadValidation::Reject(reply) = validate_request_head(&query) else {
            panic!("query should be rejected before method admission");
        };
        assert_eq!(reply.status(), http::StatusCode::BAD_REQUEST);

        for depth in [None, Some("infinity"), Some("2"), Some("")] {
            let mut request = Request::builder().method("PROPFIND").uri("/dav/docs");
            if let Some(depth) = depth {
                request = request.header("depth", depth);
            }
            let HeadValidation::Reject(reply) = validate_request_head(&request.body(()).unwrap())
            else {
                panic!("invalid depth {depth:?} was admitted");
            };
            assert_eq!(reply.status(), http::StatusCode::FORBIDDEN);
            assert_eq!(
                reply.headers()["content-type"],
                "application/xml; charset=utf-8"
            );
        }
        for depth in ["0", "1"] {
            let request = Request::builder()
                .method("PROPFIND")
                .uri("/dav/docs")
                .header("depth", depth)
                .body(())
                .unwrap();
            assert!(matches!(
                validate_request_head(&request),
                HeadValidation::Admit(_)
            ));
        }
    }

    #[tokio::test]
    async fn mounted_options_allow_remains_resource_specific() {
        // The upstream DAV handler filters its registered methods according to
        // resource kind; do not replace that behavior with a static Allow.
        let storage = || StubStorage {
            shares: Ok(vec![auth::user::storage::Share {
                id: "docs".into(),
                name: "Docs".into(),
                host: "localhost".into(),
                port: 2049,
                read_only: false,
                export_path: "/docs".into(),
            }]),
        };
        let allowed = [
            ("docs", "", "share"),
            ("docs", "file", "share"),
            ("docs", "file", "get"),
            ("docs", "directory", "share"),
            ("docs", "directory", "get"),
            ("docs", "missing", "share"),
        ];
        for (path, expected) in [
            (
                "file",
                "HEAD,GET,PUT,OPTIONS,PROPFIND,COPY,MOVE,DELETE,LOCK,UNLOCK",
            ),
            ("directory", "OPTIONS,PROPFIND,COPY,MOVE,DELETE,LOCK,UNLOCK"),
            ("missing", "OPTIONS,MKCOL,PUT,LOCK"),
        ] {
            let raw = format!(
                "OPTIONS /dav/docs/{path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            let reply = run_handle(storage(), &raw, &allowed).await.unwrap();
            assert_eq!(reply.status(), http::StatusCode::OK, "{path}");
            assert_eq!(reply.headers()["allow"], expected, "{path}");
            for name in reply.headers()["allow"].to_str().unwrap().split(',') {
                let method = http::Method::from_bytes(name.as_bytes()).unwrap();
                let descriptor = MethodDescriptor::lookup(&method).unwrap();
                assert!(super::super::mounted_methods().contains(descriptor.dav));
            }
        }
    }

    #[tokio::test]
    async fn webdav_share_discovery_distinguishes_backend_failure_from_empty_and_missing() {
        let root_req =
            "PROPFIND /dav HTTP/1.1\r\nHost: localhost\r\nDepth: 1\r\nConnection: close\r\n\r\n";
        let empty_root = run_handle(StubStorage { shares: Ok(vec![]) }, root_req, &[])
            .await
            .unwrap();
        assert_eq!(empty_root.status(), http::StatusCode::MULTI_STATUS);

        let failed_root = run_handle(
            StubStorage {
                shares: Err(Error::backend_message("catalog down")),
            },
            root_req,
            &[],
        )
        .await;
        assert!(matches!(failed_root, Err(Error::Backend(_))));

        let share_req = "PROPFIND /dav/docs/ HTTP/1.1\r\nHost: localhost\r\nDepth: 1\r\nConnection: close\r\n\r\n";
        let missing_share = run_handle(
            StubStorage { shares: Ok(vec![]) },
            share_req,
            &[("docs", "", "share")],
        )
        .await;
        assert!(matches!(missing_share, Err(Error::NotFound)));

        let failed_share = run_handle(
            StubStorage {
                shares: Err(Error::backend_message("catalog down")),
            },
            share_req,
            &[("docs", "", "share")],
        )
        .await;
        assert!(matches!(failed_share, Err(Error::Backend(_))));
    }
}
