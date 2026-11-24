use super::*;
use auth::user::storage::{Directory, MoveOutcome, Node, Share, Storage};
use std::{
    io::{Read, Write},
    sync::{Condvar, atomic::AtomicBool},
};
#[derive(Clone)]
struct Item {
    node: Node,
    data: Vec<u8>,
}
struct Tree {
    ids: Vec<String>,
    items: Mutex<BTreeMap<String, Item>>,
    revision: AtomicUsize,
    calls: AtomicUsize,
    read_only: AtomicBool,
    gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    starts: AtomicUsize,
}
impl Tree {
    fn new(ids: &[&str]) -> Self {
        let mut items = BTreeMap::new();
        for id in ids {
            for path in ["", "docs"] {
                items.insert(
                    format!("{id}/{path}"),
                    Item {
                        node: node(path, "directory", 0, "1"),
                        data: vec![],
                    },
                );
            }
        }
        Self {
            ids: ids.iter().map(|s| s.to_string()).collect(),
            items: Mutex::new(items),
            revision: AtomicUsize::new(1),
            calls: AtomicUsize::new(0),
            read_only: AtomicBool::new(false),
            gate: None,
            starts: AtomicUsize::new(0),
        }
    }
    fn key(&self, id: &str, path: &str) -> Result<String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        auth::user::storage::validate_path(path)?;
        if !self.ids.iter().any(|i| i == id) {
            return Err(Error::NotFound);
        }
        Ok(format!("{id}/{path}"))
    }
    fn put(&self, id: &str, path: &str, kind: &str, bytes: Vec<u8>) -> Result<Node> {
        let key = self.key(id, path)?;
        let mut items = self.items.lock().unwrap();
        if items.contains_key(&key) {
            return Err(Error::Conflict("exists".into()));
        }
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let node = node(path, kind, bytes.len() as u64, &revision.to_string());
        items.insert(
            key,
            Item {
                node: node.clone(),
                data: bytes,
            },
        );
        Ok(node)
    }
    fn writable(&self) -> Result<()> {
        if self.read_only.load(Ordering::SeqCst) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
fn node(path: &str, kind: &str, size: u64, version: &str) -> Node {
    Node {
        name: path.rsplit('/').next().unwrap_or("").into(),
        kind: kind.into(),
        size,
        modified_unix_seconds: 1700000000,
        mode: 0o755,
        uid: 1000,
        gid: 1000,
        version: version.into(),
    }
}
impl Storage for Tree {
    fn shares(&self) -> Vec<Share> {
        self.ids
            .iter()
            .map(|id| Share {
                id: id.clone(),
                name: id.clone(),
                host: "localhost".into(),
                port: 2049,
                export_path: "/".into(),
                read_only: self.read_only.load(Ordering::SeqCst),
            })
            .collect()
    }
    fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::NotFound)
    }
    fn stat(&self, id: &str, path: &str) -> Result<Node> {
        let key = self.key(id, path)?;
        self.items
            .lock()
            .unwrap()
            .get(&key)
            .map(|v| v.node.clone())
            .ok_or(Error::NotFound)
    }
    fn download(&self, id: &str, path: &str, version: &str, out: &mut dyn Write) -> Result<()> {
        let key = self.key(id, path)?;
        let item = self
            .items
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or(Error::NotFound)?;
        if item.node.version != version {
            return Err(Error::Conflict("version".into()));
        }
        for chunk in item.data.chunks(32 * 1024) {
            out.write_all(chunk)?;
        }
        Ok(())
    }
    fn upload(&self, id: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        self.writable()?;
        self.starts.fetch_add(1, Ordering::SeqCst);
        if let Some(gate) = &self.gate {
            let mut open = gate.0.lock().unwrap();
            while !*open {
                open = gate.1.wait(open).unwrap();
            }
        }
        let mut bytes = vec![];
        input.read_to_end(&mut bytes)?;
        self.put(id, path, "file", bytes)
    }
    fn replace(&self, _: &str, _: &str, _: &str, _: &mut dyn Read, _: &str) -> Result<Node> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::NotFound)
    }
    fn mkdir(&self, _: &str, _: &str) -> Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::NotFound)
    }
    fn delete(&self, id: &str, path: &str, version: &str) -> Result<()> {
        self.writable()?;
        let key = self.key(id, path)?;
        let mut items = self.items.lock().unwrap();
        if items.get(&key).ok_or(Error::NotFound)?.node.version != version {
            return Err(Error::Conflict("version".into()));
        }
        items.remove(&key);
        Ok(())
    }
    fn copy(
        &self,
        id: &str,
        path: &str,
        version: &str,
        to: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.writable()?;
        let key = self.key(id, path)?;
        let item = self
            .items
            .lock()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or(Error::NotFound)?;
        if item.node.version != version || cancel.load(Ordering::SeqCst) {
            return Err(Error::Conflict("version or cancel".into()));
        }
        self.put(to, target, "file", item.data)
    }
    fn move_item(
        &self,
        id: &str,
        path: &str,
        version: &str,
        to: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.copy(id, path, version, to, target, cancel)?;
        self.delete(id, path, version)?;
        Ok(MoveOutcome {
            source_removed: true,
        })
    }
}
fn config(idp: &Idp, tree: Arc<Tree>) -> Config {
    let mut c = idp.config();
    c.initial_mappings.clear();
    c.console = Some(Arc::new(ShellFixture));
    c.user_files = Some(tree.clone());
    c.user_objects = Some(tree);
    c.rbac = Some(rbac_policy(
        &["groups"],
        "g, groups:operators, role:user\np, role:user, shares, get, dataset-7, allow\np, role:user, files, list, dataset-7/, allow\np, role:user, files, *, dataset-7/docs/*, allow\np, role:user, objects, *, data/docs/*, allow",
    ));
    c
}

#[test]
fn file_and_object_http_operations_streaming_isolation_and_cancel_lease() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(run_files_flow());
}

async fn run_files_flow() {
    let idp = Idp::start().await;
    let client = reqwest::Client::new();

    // Phase 1: file & object streaming operations and per-resource authorization.
    let tree = Arc::new(Tree::new(&["dataset-7", "data", "private"]));
    let authority = Authority::new(Arc::new(Memory::default()), config(&idp, tree.clone()))
        .await
        .unwrap();
    let session = oidc_session(&idp, &authority).await;
    assert!(!session.is_admin);
    let server = authority
        .clone()
        .serve_with_shutdown_timeout("127.0.0.1:0".parse().unwrap(), Duration::from_millis(100))
        .await
        .unwrap();
    let base = format!("http://{}", server.local_addr());
    let cookie = format!("gamja_session={}", session.cookie);
    let post = |kind: &str, suffix: &str| {
        client
            .post(format!("{base}/console/api/user/{kind}/{suffix}"))
            .header("Cookie", &cookie)
            .header("Origin", "http://127.0.0.1:33333")
            .header("X-CSRF-Token", &session.csrf_token)
    };
    let shares = json_resp(
        client
            .get(format!("{base}/console/api/user/files/shares"))
            .header("Cookie", &cookie),
    )
    .await;
    assert_eq!(shares["shares"].as_array().unwrap().len(), 1);
    assert_eq!(shares["shares"][0]["id"], "dataset-7");
    let payload = vec![37u8; 2 * 1024 * 1024 + 17];
    for (kind, id) in [("files", "dataset-7"), ("objects", "data")] {
        let response = post(kind, &format!("upload?share={id}&path=docs%2Fbody"))
            .body(payload.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 201);
        let item: Value = response.json().await.unwrap();
        let version = item["version"].as_str().unwrap();
        let response = client
            .get(format!("{base}/console/api/user/{kind}/download"))
            .query(&[("share", id), ("path", "docs/body"), ("version", version)])
            .header("Cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(
            response.headers()["content-disposition"]
                .to_str()
                .unwrap()
                .starts_with("attachment")
        );
        assert_eq!(response.bytes().await.unwrap().as_ref(), payload);
        assert_eq!(
            status(post(kind, &format!("upload?share={id}&path=docs%2Fbody")).body("overwrite"))
                .await,
            409
        );
        let command = |op: &str, target: Option<&str>, version: &str| json!({"operation":op,"share":id,"path":"docs/body","version":version,"target":target,"target_share":id});
        assert_eq!(
            status(post(kind, "command").json(&command("copy", Some("docs/copied"), version)))
                .await,
            200
        );
        assert_eq!(
            status(post(kind, "command").json(&command("move", Some("docs/moved"), version))).await,
            200
        );
        assert!(tree.stat(id, "docs/body").is_err());
        let moved = tree.stat(id, "docs/moved").unwrap();
        assert_eq!(
            status(post(kind, "command").json(
                &json!({"operation":"delete","share":id,"path":"docs/moved","version":"stale"})
            ))
            .await,
            409
        );
        assert_eq!(status(post(kind, "command").json(&json!({"operation":"delete","share":id,"path":"docs/moved","version":moved.version}))).await, 200);
    }
    let before = tree.calls.load(Ordering::SeqCst);
    assert_eq!(
        status(post("files", "list").json(&json!({"share":"private","path":"docs"}))).await,
        401
    );
    assert_eq!(
        status(post("files", "mkdir").json(&json!({"share":"dataset-7","path":"../outside"})))
            .await,
        400
    );
    assert_eq!(tree.calls.load(Ordering::SeqCst), before);
    assert_eq!(
        status(post("objects", "command").json(&json!({"operation":"copy","share":"data","path":"docs/copied","version":tree.stat("data","docs/copied").unwrap().version,"target":"docs/denied","target_share":"private"}))).await,
        401
    );
    tree.read_only.store(true, Ordering::SeqCst);
    assert_eq!(
        status(post("files", "upload?share=dataset-7&path=docs%2Fdenied").body("data")).await,
        401
    );
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();

    // Phase 2: stalled uploads stay off the 1-thread auth blocking pool.
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    struct OpenGateOnDrop(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for OpenGateOnDrop {
        fn drop(&mut self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }
    let _gate_guard = OpenGateOnDrop(gate.clone());
    let mut gated = Tree::new(&["dataset-7"]);
    gated.gate = Some(gate.clone());
    let gated = Arc::new(gated);
    let authority = Authority::new(Arc::new(Memory::default()), config(&idp, gated.clone()))
        .await
        .unwrap();
    let session = oidc_session(&idp, &authority).await;
    let server = authority
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let cookie = format!("gamja_session={}", session.cookie);
    let mut tasks = Vec::new();
    for name in ["one", "two"] {
        let request = client
            .post(format!(
                "http://{}/console/api/user/files/upload?share=dataset-7&path=docs%2F{name}",
                server.local_addr()
            ))
            .header("Origin", "http://127.0.0.1:33333")
            .header("Cookie", &cookie)
            .header("X-CSRF-Token", &session.csrf_token)
            .body("data");
        tasks.push(tokio::spawn(async move { status(request).await }));
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while gated.starts.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let session_status = tokio::time::timeout(
        Duration::from_secs(1),
        status(
            client
                .get(format!("http://{}/auth/session", server.local_addr()))
                .header("Cookie", &cookie),
        ),
    )
    .await
    .unwrap();
    assert_eq!(session_status, 200);
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    for task in tasks {
        assert_eq!(task.await.unwrap(), 201);
    }
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();

    // Phase 3: cancelled streaming upload retains worker and memory lease until exit.
    *gate.0.lock().unwrap() = false;
    gated.starts.store(0, Ordering::SeqCst);
    let charged = Arc::new(AtomicUsize::new(0));
    struct Lease(Arc<AtomicUsize>, usize);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(self.1, Ordering::SeqCst);
        }
    }
    let mut cfg = config(&idp, gated.clone());
    let observed = charged.clone();
    cfg.memory_reserve = Some(Arc::new(move |n| {
        observed.fetch_add(n, Ordering::SeqCst);
        Ok(Box::new(Lease(observed.clone(), n)))
    }));
    let authority = Authority::new(Arc::new(Memory::default()), cfg)
        .await
        .unwrap();
    let session = oidc_session(&idp, &authority).await;
    let server = authority
        .clone()
        .serve_with_shutdown_timeout("127.0.0.1:0".parse().unwrap(), Duration::from_millis(100))
        .await
        .unwrap();
    use futures_util::StreamExt;
    let body = futures_util::stream::once(async {
        Ok::<_, std::io::Error>(Bytes::from(vec![9; 64 * 1024]))
    })
    .chain(futures_util::stream::pending());
    let request = client
        .post(format!(
            "http://{}/console/api/user/files/upload?share=dataset-7&path=docs%2Finterrupted",
            server.local_addr()
        ))
        .header("Origin", "http://127.0.0.1:33333")
        .header("Cookie", format!("gamja_session={}", session.cookie))
        .header("X-CSRF-Token", session.csrf_token)
        .header("Content-Length", 128 * 1024)
        .body(reqwest::Body::wrap_stream(body));
    let task = tokio::spawn(async move { request.send().await });
    tokio::time::timeout(Duration::from_secs(2), async {
        while gated.starts.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    task.abort();
    let _ = task.await;
    server.shutdown().await.unwrap();
    assert!(authority.quiesce(Duration::from_millis(10)).await.is_err());
    assert!(charged.load(Ordering::SeqCst) > 0);
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
    assert_eq!(charged.load(Ordering::SeqCst), 0);
    assert!(gated.stat("dataset-7", "docs/interrupted").is_err());
}
