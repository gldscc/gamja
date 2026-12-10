//! WebDAV head validation, source authorization, and `/dav` root `OPTIONS`/`PROPFIND` responses.

use crate::{Context, FileKind, State, request::path, response};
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
    let source_kind = FileKind::of_opt(node);
    let directory = source_kind.is_some_and(FileKind::is_dir);
    let actions: &[&str] = match method {
        "GET" | "HEAD" => &["get"],
        "PROPFIND" => &[source_kind.unwrap_or(FileKind::File).read_action()],
        "OPTIONS" => &["share"],
        "MKCOL" => &["mkdir"],
        "DELETE" => &["delete"],
        "MOVE" => auth::user::FILE_MOVE_SOURCE_ACTIONS,
        "COPY" => &["get"],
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
    if path.is_empty() && matches!(method, "PUT" | "DELETE" | "MOVE" | "MKCOL" | "COPY") {
        return Some(response(403, "share roots are managed through the catalog"));
    }
    if directory && matches!(method, "MOVE" | "DELETE" | "COPY") {
        let subtree_actions = match method {
            "COPY" => &["get", "list"][..],
            "MOVE" => auth::user::FILE_MOVE_SUBTREE_ACTIONS,
            _ => &["delete"][..],
        };
        if !auth.permissions.subtree(share, path, subtree_actions) {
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
        _ => Ok(response(405, "mount an individual share under /dav/SHARE/")),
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
            "MOVE",
            Some(&file),
            &headers,
        );
        assert_eq!(denied.unwrap().status(), http::StatusCode::FORBIDDEN);

        let read_only = context(&[("s1", "private/secret.txt", "get")], &[]);
        let denied = authorize_source_request(
            &read_only,
            "s1",
            "private/secret.txt",
            "MOVE",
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
                "MOVE",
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
            "MOVE",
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
            authorize_source_request(&full_subtree, "s1", "private", "MOVE", Some(&dir), &headers,)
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
        fn stat(&self, _: &str, _: &str) -> Result<Node> {
            Err(Error::NotFound)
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
