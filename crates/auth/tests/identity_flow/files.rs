use super::*;
use auth::user::storage::{Directory, MoveOutcome, Node, Share, Storage};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{Condvar, Mutex, atomic::AtomicBool},
};

#[derive(Clone)]
struct Item {
    node: Node,
    data: Vec<u8>,
}
struct Tree {
    ids: Vec<String>,
    items: Mutex<BTreeMap<String, Item>>,
    rev: AtomicUsize,
    calls: AtomicUsize,
    ro: AtomicBool,
    gate: Option<Arc<(Mutex<bool>, Condvar)>>,
    starts: AtomicUsize,
}
impl Tree {
    fn new(ids: &[&str]) -> Self {
        let mut items = BTreeMap::new();
        for id in ids {
            for p in ["", "docs"] {
                items.insert(
                    format!("{id}/{p}"),
                    Item {
                        node: mk_node(p, "directory", 0, "1"),
                        data: vec![],
                    },
                );
            }
        }
        Self {
            ids: ids.iter().map(|s| (*s).into()).collect(),
            items: Mutex::new(items),
            rev: AtomicUsize::new(1),
            calls: AtomicUsize::new(0),
            ro: AtomicBool::new(false),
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
    fn put(&self, id: &str, path: &str, kind: &str, data: Vec<u8>) -> Result<Node> {
        let k = self.key(id, path)?;
        let mut items = self.items.lock().unwrap();
        if items.contains_key(&k) {
            return Err(Error::Conflict("exists".into()));
        }
        let ver = (self.rev.fetch_add(1, Ordering::SeqCst) + 1).to_string();
        let n = mk_node(path, kind, data.len() as u64, &ver);
        items.insert(
            k,
            Item {
                node: n.clone(),
                data,
            },
        );
        Ok(n)
    }
    fn writable(&self) -> Result<()> {
        if self.ro.load(Ordering::SeqCst) {
            Err(Error::Unauthorized)
        } else {
            Ok(())
        }
    }
}
fn mk_node(path: &str, kind: &str, size: u64, version: &str) -> Node {
    Node {
        name: path.rsplit('/').next().unwrap_or("").into(),
        kind: kind.into(),
        size,
        modified_unix_seconds: 1_700_000_000,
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
            .map(|id| common::share(id, id, self.ro.load(Ordering::SeqCst), "/"))
            .collect()
    }
    fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(Error::NotFound)
    }
    fn stat(&self, id: &str, path: &str) -> Result<Node> {
        let k = self.key(id, path)?;
        self.items
            .lock()
            .unwrap()
            .get(&k)
            .map(|v| v.node.clone())
            .ok_or(Error::NotFound)
    }
    fn download(&self, id: &str, path: &str, ver: &str, out: &mut dyn Write) -> Result<()> {
        let k = self.key(id, path)?;
        let item = self
            .items
            .lock()
            .unwrap()
            .get(&k)
            .cloned()
            .ok_or(Error::NotFound)?;
        if item.node.version != ver {
            return Err(Error::Conflict("version".into()));
        }
        for ch in item.data.chunks(32 * 1024) {
            out.write_all(ch)?;
        }
        Ok(())
    }
    fn upload(&self, id: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        self.writable()?;
        self.starts.fetch_add(1, Ordering::SeqCst);
        if let Some(g) = &self.gate {
            let mut open = g.0.lock().unwrap();
            while !*open {
                open = g.1.wait(open).unwrap();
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
    fn delete(&self, id: &str, path: &str, ver: &str) -> Result<()> {
        self.writable()?;
        let k = self.key(id, path)?;
        let mut items = self.items.lock().unwrap();
        if items.get(&k).ok_or(Error::NotFound)?.node.version != ver {
            return Err(Error::Conflict("version".into()));
        }
        items.remove(&k);
        Ok(())
    }
    fn copy(
        &self,
        id: &str,
        path: &str,
        ver: &str,
        to: &str,
        tgt: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        self.writable()?;
        let k = self.key(id, path)?;
        let item = self
            .items
            .lock()
            .unwrap()
            .get(&k)
            .cloned()
            .ok_or(Error::NotFound)?;
        if item.node.version != ver || cancel.load(Ordering::SeqCst) {
            return Err(Error::Conflict("vc".into()));
        }
        self.put(to, tgt, "file", item.data)
    }
    fn move_item(
        &self,
        id: &str,
        path: &str,
        ver: &str,
        to: &str,
        tgt: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.copy(id, path, ver, to, tgt, cancel)?;
        self.delete(id, path, ver)?;
        Ok(MoveOutcome {
            source_removed: true,
        })
    }
}

fn files_cfg(idp: &MockIdp, tree: Arc<Tree>) -> Config {
    let mut c = idp.config();
    c.ports.console = Some(Arc::new(NullConsole));
    c.ports.user_files = Some(tree.clone());
    c.ports.user_objects = Some(tree);
    c
}

fn seed_files_role(auth: &Authority, issuer: &str) {
    seed_role(
        auth,
        "root",
        "files-user",
        &json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "gamja:issuer": issuer,
                        "gamja:claim/groups": ["operators"]
                    }
                }
            }]
        })
        .to_string(),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:*","Resource":"arn:gamja:webdav:::share/dataset-7/docs/*"},{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::data/docs/*"}]}"#,
        false,
    );
}

#[test]
fn file_and_object_http_operations_streaming_isolation_and_cancel_lease() {
    tokio::runtime::Builder::new_current_thread().enable_all().max_blocking_threads(3).build().unwrap().block_on(async {
        let idp = MockIdp::start().await;
        // Phase 1: file & object streaming CRUD + RBAC isolation + read-only guard.
        let tree = Arc::new(Tree::new(&["dataset-7", "data", "private"]));
        let auth = Authority::new(Arc::new(Memory::default()), files_cfg(&idp, tree.clone())).await.unwrap();
        seed_files_role(&auth, &idp.issuer);
        let sess = oidc_session(&idp, &auth).await;
        let sc = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
        assert!(!sess.is_admin);
        let srv = auth.clone().serve_with_shutdown_timeout("127.0.0.1:0".parse().unwrap(), Duration::from_millis(100)).await.unwrap();
        let h = Http::new(srv.local_addr(), "http://127.0.0.1:33333");
        let sh = h.get_json("/console/api/user/files/shares", Some(&sess.cookie)).await;
        assert!(sh["shares"].as_array().unwrap().len() == 1 && sh["shares"][0]["id"] == "dataset-7");

        let payload = vec![37u8; 2 * 1024 * 1024 + 17];
        for (k, id) in [("files", "dataset-7"), ("objects", "data")] {
            let p = format!("/console/api/user/{k}");
            let up = h.send(h.post_raw(&format!("{p}/upload?share={id}&path=docs%2Fbody"), sc).body(payload.clone())).await;
            assert_eq!(up.status, 201);
            let ver = up.json::<Value>().unwrap()["version"].as_str().unwrap().to_owned();
            let q = form_body(&[("share", id), ("path", "docs/body"), ("version", &ver)]);
            let dl = h.send(h.get(&format!("{p}/download?{q}"), Some(&sess.cookie))).await;
            assert!(dl.status == 200 && dl.headers["content-disposition"].to_str().unwrap().starts_with("attachment") && dl.body.as_ref() == payload);
            assert_eq!(h.send(h.post_raw(&format!("{p}/upload?share={id}&path=docs%2Fbody"), sc).body("x")).await.status.as_u16(), 409);
            let cmd = format!("{p}/command");
            assert_eq!(h.post_st(&cmd, sc, json!({"operation":"copy","share":id,"path":"docs/body","version":ver,"target":"docs/copied","target_share":id})).await, 200);
            assert_eq!(h.post_st(&cmd, sc, json!({"operation":"move","share":id,"path":"docs/body","version":ver,"target":"docs/moved","target_share":id})).await, 200);
            let moved = tree.stat(id, "docs/moved").unwrap();
            assert!(tree.stat(id, "docs/body").is_err());
            assert_eq!(h.post_st(&cmd, sc, json!({"operation":"delete","share":id,"path":"docs/moved","version":"stale"})).await, 409);
            assert_eq!(h.post_st(&cmd, sc, json!({"operation":"delete","share":id,"path":"docs/moved","version":moved.version})).await, 200);
        }
        let b = tree.calls.load(Ordering::SeqCst);
        assert_eq!(h.post_st("/console/api/user/files/list", sc, json!({"share":"private","path":"docs"})).await, 401);
        assert_eq!(h.post_st("/console/api/user/files/mkdir", sc, json!({"share":"dataset-7","path":"../outside"})).await, 400);
        assert_eq!(tree.calls.load(Ordering::SeqCst), b);
        let cv = tree.stat("data", "docs/copied").unwrap().version;
        assert_eq!(h.post_st("/console/api/user/objects/command", sc, json!({"operation":"copy","share":"data","path":"docs/copied","version":cv,"target":"docs/denied","target_share":"private"})).await, 401);
        tree.ro.store(true, Ordering::SeqCst);
        assert_eq!(h.send(h.post_raw("/console/api/user/files/upload?share=dataset-7&path=docs%2Fdenied", sc).body("data")).await.status.as_u16(), 401);
        srv.shutdown().await.unwrap();
        auth.quiesce(Duration::from_secs(2)).await.unwrap();

        // Phase 2 & 3: file_slots(2) bounds transfers on the 3-thread blocking pool so /auth/session stays responsive; cancelled upload retains memory lease until exit.
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        struct OpenGate(Arc<(Mutex<bool>, Condvar)>);
        impl Drop for OpenGate { fn drop(&mut self) { *self.0.0.lock().unwrap() = true; self.0.1.notify_all(); } }
        let _gg = OpenGate(gate.clone());
        let mut gt = Tree::new(&["dataset-7"]);
        gt.gate = Some(gate.clone());
        let gated = Arc::new(gt);
        let auth = Authority::new(Arc::new(Memory::default()), files_cfg(&idp, gated.clone())).await.unwrap();
        seed_files_role(&auth, &idp.issuer);
        let sess = oidc_session(&idp, &auth).await;
        let sc = Some((sess.cookie.as_str(), sess.csrf_token.as_str()));
        let srv = auth.clone().serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let h = Http::new(srv.local_addr(), "http://127.0.0.1:33333");
        let tasks: Vec<_> = ["one", "two"].into_iter().map(|n| {
            let cli = h.cli.clone();
            let req = h.post_raw(&format!("/console/api/user/files/upload?share=dataset-7&path=docs%2F{n}"), sc).body("data");
            tokio::spawn(async move { cli.send(req).await.unwrap().status.as_u16() })
        }).collect();
        tokio::time::timeout(Duration::from_secs(2), async { while gated.starts.load(Ordering::SeqCst) < 2 { tokio::task::yield_now().await; } }).await.unwrap();
        assert_eq!(h.send(h.post_raw("/console/api/user/files/upload?share=dataset-7&path=docs%2Fthree", sc).body("data")).await.status.as_u16(), 429);
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), h.get_st("/auth/session", Some(&sess.cookie))).await.unwrap(), 200);
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        for t in tasks { assert_eq!(t.await.unwrap(), 201); }
        srv.shutdown().await.unwrap();
        auth.quiesce(Duration::from_secs(2)).await.unwrap();

        *gate.0.lock().unwrap() = false;
        gated.starts.store(0, Ordering::SeqCst);
        let charged = Arc::new(AtomicUsize::new(0));
        struct Lease(Arc<AtomicUsize>, usize);
        impl Drop for Lease { fn drop(&mut self) { self.0.fetch_sub(self.1, Ordering::SeqCst); } }
        let mut cfg = files_cfg(&idp, gated.clone());
        let obs = charged.clone();
        cfg.ports.memory_reserve = Some(Arc::new(move |n| { obs.fetch_add(n, Ordering::SeqCst); Ok(Box::new(Lease(obs.clone(), n))) }));
        let auth = Authority::new(Arc::new(Memory::default()), cfg).await.unwrap();
        seed_files_role(&auth, &idp.issuer);
        let sess = oidc_session(&idp, &auth).await;
        let srv = auth.clone().serve_with_shutdown_timeout("127.0.0.1:0".parse().unwrap(), Duration::from_millis(100)).await.unwrap();
        let addr = srv.local_addr();
        let head = format!(
            "POST /console/api/user/files/upload?share=dataset-7&path=docs%2Finterrupted HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://127.0.0.1:33333\r\nCookie: gamja_session={}\r\nX-CSRF-Token: {}\r\nContent-Length: {}\r\n\r\n",
            sess.cookie,
            sess.csrf_token,
            128 * 1024
        );
        let t = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(head.as_bytes()).await.unwrap();
            s.write_all(&vec![9u8; 64 * 1024]).await.unwrap();
            std::future::pending::<()>().await;
        });
        tokio::time::timeout(Duration::from_secs(2), async { while gated.starts.load(Ordering::SeqCst) == 0 { tokio::task::yield_now().await; } }).await.unwrap();
        t.abort();
        let _ = t.await;
        srv.shutdown().await.unwrap();
        assert!(auth.quiesce(Duration::from_millis(10)).await.is_err() && charged.load(Ordering::SeqCst) > 0);
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        auth.quiesce(Duration::from_secs(2)).await.unwrap();
        assert!(charged.load(Ordering::SeqCst) == 0 && gated.stat("dataset-7", "docs/interrupted").is_err());
    });
}
