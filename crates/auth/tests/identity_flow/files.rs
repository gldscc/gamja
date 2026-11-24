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
    started: AtomicBool,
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
            started: AtomicBool::new(false),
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
    fn list(&self, id: &str, path: &str, after: Option<&str>, limit: usize) -> Result<Directory> {
        let key = self.key(id, path)?;
        let prefix = if path.is_empty() {
            key.clone()
        } else {
            format!("{key}/")
        };
        let items = self.items.lock().unwrap();
        let mut entries: Vec<_> = items
            .iter()
            .filter_map(|(key, item)| {
                key.strip_prefix(&prefix)
                    .filter(|s| !s.is_empty() && !s.contains('/') && after.is_none_or(|a| *s > a))
                    .map(|_| item.node.clone())
            })
            .take(limit + 1)
            .collect();
        let next_cursor = if entries.len() > limit {
            entries.pop();
            entries.last().map(|n| n.name.clone())
        } else {
            None
        };
        Ok(Directory {
            version: if path.is_empty() || path == "docs" {
                "1".into()
            } else {
                items.get(&key).ok_or(Error::NotFound)?.node.version.clone()
            },
            entries,
            next_cursor,
        })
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
        self.started.store(true, Ordering::SeqCst);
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
    fn replace(
        &self,
        id: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        _: &str,
    ) -> Result<Node> {
        self.writable()?;
        let key = self.key(id, path)?;
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;
        let mut items = self.items.lock().unwrap();
        if items.get(&key).ok_or(Error::NotFound)?.node.version != version {
            return Err(Error::Conflict("version".into()));
        }
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        let node = node(path, "file", data.len() as u64, &revision.to_string());
        items.insert(
            key,
            Item {
                node: node.clone(),
                data,
            },
        );
        Ok(node)
    }
    fn mkdir(&self, id: &str, path: &str) -> Result<()> {
        self.writable()?;
        self.put(id, path, "directory", vec![])?;
        Ok(())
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
    c.rbac=Some(Arc::new(auth::rbac::Policy::new(auth::rbac::Settings{scopes:vec!["groups".into()],default_role:None,policy_csv:"g, groups:operators, role:user\np, role:user, shares, get, dataset-7, allow\np, role:user, files, list, dataset-7/, allow\np, role:user, files, *, dataset-7/docs/*, allow\np, role:user, objects, *, data/docs/*, allow".into()}).unwrap()));
    c
}

#[tokio::test]
async fn file_and_object_http_operations_stream_and_authorize_each_resource() {
    let idp = Idp::start().await;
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
    let client = reqwest::Client::new();
    let cookie = format!("gamja_session={}", session.cookie);
    let post = |kind: &str, suffix: &str| {
        client
            .post(format!("{base}/console/api/user/{kind}/{suffix}"))
            .header("Cookie", &cookie)
            .header("Origin", "http://127.0.0.1:33333")
            .header("X-CSRF-Token", &session.csrf_token)
    };
    let shares: Value = client
        .get(format!("{base}/console/api/user/files/shares"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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
            post(kind, &format!("upload?share={id}&path=docs%2Fbody"))
                .body("overwrite")
                .send()
                .await
                .unwrap()
                .status(),
            409
        );
        let command = |op: &str, target: Option<&str>, version: &str| json!({"operation":op,"share":id,"path":"docs/body","version":version,"target":target,"target_share":id});
        assert_eq!(
            post(kind, "command")
                .json(&command("copy", Some("docs/copied"), version))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            post(kind, "command")
                .json(&command("move", Some("docs/moved"), version))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert!(tree.stat(id, "docs/body").is_err());
        let moved = tree.stat(id, "docs/moved").unwrap();
        assert_eq!(
            post(kind, "command")
                .json(
                    &json!({"operation":"delete","share":id,"path":"docs/moved","version":"stale"})
                )
                .send()
                .await
                .unwrap()
                .status(),
            409
        );
        assert_eq!(post(kind,"command").json(&json!({"operation":"delete","share":id,"path":"docs/moved","version":moved.version})).send().await.unwrap().status(),200);
    }
    let before = tree.calls.load(Ordering::SeqCst);
    assert_eq!(
        post("files", "list")
            .json(&json!({"share":"private","path":"docs"}))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        post("files", "mkdir")
            .json(&json!({"share":"dataset-7","path":"../outside"}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(tree.calls.load(Ordering::SeqCst), before);
    assert_eq!(post("objects","command").json(&json!({"operation":"copy","share":"data","path":"docs/copied","version":tree.stat("data","docs/copied").unwrap().version,"target":"docs/denied","target_share":"private"})).send().await.unwrap().status(),401);
    tree.read_only.store(true, Ordering::SeqCst);
    assert_eq!(
        post("files", "upload?share=dataset-7&path=docs%2Fdenied")
            .body("data")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    server.shutdown().await.unwrap();
    authority.quiesce(Duration::from_secs(2)).await.unwrap();
}
#[tokio::test]
async fn cancelled_file_upload_keeps_actual_worker_and_memory_lease_until_it_stops() {
    let idp = Idp::start().await;
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    struct OpenGateOnDrop(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for OpenGateOnDrop {
        fn drop(&mut self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }
    let _gate_guard = OpenGateOnDrop(gate.clone());
    let mut tree = Tree::new(&["dataset-7"]);
    tree.gate = Some(gate.clone());
    let tree = Arc::new(tree);
    let charged = Arc::new(AtomicUsize::new(0));
    struct Lease(Arc<AtomicUsize>, usize);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(self.1, Ordering::SeqCst);
        }
    }
    let mut config = config(&idp, tree.clone());
    let observed = charged.clone();
    config.memory_reserve = Some(Arc::new(move |n| {
        observed.fetch_add(n, Ordering::SeqCst);
        Ok(Box::new(Lease(observed.clone(), n)))
    }));
    let authority = Authority::new(Arc::new(Memory::default()), config)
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
    let request = reqwest::Client::new()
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
        while !tree.started.load(Ordering::SeqCst) {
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
    assert!(tree.stat("dataset-7", "docs/interrupted").is_err());
}

#[test]
fn stalled_uploads_do_not_occupy_the_authentication_blocking_pool() {
    tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(1).build().unwrap().block_on(async{
        let idp=Idp::start().await;let gate=Arc::new((Mutex::new(false),Condvar::new()));
        struct Open(Arc<(Mutex<bool>,Condvar)>);impl Drop for Open{fn drop(&mut self){*self.0.0.lock().unwrap()=true;self.0.1.notify_all();}}
        let _open=Open(gate.clone());let mut tree=Tree::new(&["dataset-7"]);tree.gate=Some(gate.clone());let tree=Arc::new(tree);
        let authority=Authority::new(Arc::new(Memory::default()),config(&idp,tree.clone())).await.unwrap();let session=oidc_session(&idp,&authority).await;
        let server=authority.clone().serve("127.0.0.1:0".parse().unwrap()).await.unwrap();let client=reqwest::Client::new();let cookie=format!("gamja_session={}",session.cookie);let mut tasks=Vec::new();
        for name in ["one","two"] {let request=client.post(format!("http://{}/console/api/user/files/upload?share=dataset-7&path=docs%2F{name}",server.local_addr())).header("Origin","http://127.0.0.1:33333").header("Cookie",&cookie).header("X-CSRF-Token",&session.csrf_token).body("data");tasks.push(tokio::spawn(async move{request.send().await.unwrap()}));}
        tokio::time::timeout(Duration::from_secs(2),async{while tree.starts.load(Ordering::SeqCst)<2{tokio::task::yield_now().await;}}).await.unwrap();
        let response=tokio::time::timeout(Duration::from_secs(1),client.get(format!("http://{}/auth/session",server.local_addr())).header("Cookie",&cookie).send()).await.unwrap().unwrap();assert_eq!(response.status(),200);
        *gate.0.lock().unwrap()=true;gate.1.notify_all();for task in tasks{assert_eq!(task.await.unwrap().status(),201);}
        server.shutdown().await.unwrap();authority.quiesce(Duration::from_secs(2)).await.unwrap();
    });
}
