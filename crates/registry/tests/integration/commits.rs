#![allow(clippy::disallowed_types)]
use crate::support::*;
use contracts::{StateMutation, StatePage, StateStore};
use model::{Error, Result};
use std::{
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

struct CleanupGate {
    armed: AtomicUsize,
    entered: tokio::sync::Notify,
    released: Mutex<bool>,
    changed: Condvar,
}
impl CleanupGate {
    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }
}
struct ReleaseOnDrop(Arc<CleanupGate>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct LostReplies {
    inner: Arc<dyn StateStore>,
    remaining: AtomicUsize,
}
impl StateStore for LostReplies {
    fn load(&self, k: &str) -> Result<Option<contracts::StateValue>> {
        self.inner.load(k)
    }
    fn save(&self, k: &str, v: &[u8]) -> Result<()> {
        self.inner.save(k, v)
    }
    fn remove(&self, k: &str) -> Result<()> {
        self.inner.remove(k)
    }
    fn list(&self, p: &str, a: Option<&str>, l: usize) -> Result<StatePage> {
        self.inner.list(p, a, l)
    }
    fn apply(&self, ch: &[StateMutation]) -> Result<()> {
        let part_add = ch
            .iter()
            .any(|c| c.key.starts_with("part/") && c.value.is_some());
        let frozen = ch.iter().any(|c| {
            c.key.starts_with("upload/")
                && c.value.as_ref().is_some_and(|b| {
                    serde_json::from_slice::<serde_json::Value>(b)
                        .is_ok_and(|v| v["phase"] == "finalizing")
                })
        });
        let cleaned = ch
            .iter()
            .any(|c| c.key.starts_with("part/") && c.value.is_none())
            && ch
                .iter()
                .any(|c| c.key.starts_with("gc/") && c.value.is_none());
        let flag = if part_add && frozen {
            1
        } else if cleaned {
            2
        } else {
            0
        };
        self.inner.apply(ch)?;
        if flag != 0 && self.remaining.fetch_and(!flag, Ordering::AcqRel) & flag != 0 {
            return Err(Error::OutcomeUnknown("injected state reply loss".into()));
        }
        Ok(())
    }
}

#[tokio::test]
async fn durable_terminal_cleanup_gc_and_lost_replies_survive_reopen_without_retry_commits() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("pool.img");
    let body = b"first durable layer";
    let (d1, d2) = (digest(body), digest(b"second durable layer"));
    let fault_body = vec![7u8; 65536];
    let first_target;
    {
        let p = pool(&img);
        // 1. Terminal commit releases repo lock before cleanup; failed cleanup leaves GC marker.
        let recs = p.protocol_records("registry-state").unwrap();
        let gate = Arc::new(CleanupGate {
            armed: AtomicUsize::new(1),
            entered: tokio::sync::Notify::new(),
            released: Mutex::new(false),
            changed: Condvar::new(),
        });
        let _guard = ReleaseOnDrop(gate.clone());
        let mut h = HookObjects::new(p.tenant_protocol_objects("registry-blobs").unwrap());
        let g = gate.clone();
        h.on_delete = Some(Box::new(move |k| {
            if k.starts_with("upload-data/") && g.armed.swap(0, Ordering::AcqRel) == 1 {
                g.entered.notify_one();
                let rel = g.released.lock().unwrap();
                let _ = g
                    .changed
                    .wait_timeout_while(rel, Duration::from_secs(10), |r| !*r)
                    .unwrap();
                return Err(Error::ResourceExhausted("injected cleanup failure".into()));
            }
            Ok(false)
        }));
        let srv = Running::with_stores(Arc::new(h), recs.clone(), |_| {}).await;
        let first = srv.begin("shared").await;
        first_target = param(&first, "digest", &d1);
        let (addr, pt) = (srv.address, first_target.clone());
        let pending =
            tokio::spawn(async move { call(addr, "PUT", &pt, body, &[], Some("writer")).await });
        tokio::time::timeout(Duration::from_secs(3), gate.entered.notified())
            .await
            .unwrap();

        let id = path(&first).rsplit('/').next().unwrap().to_owned();
        let up: serde_json::Value =
            serde_json::from_slice(&recs.load(&format!("upload/{id}")).unwrap().unwrap()).unwrap();
        assert_eq!(
            (up["phase"].as_str(), up["digest"].as_str()),
            (Some("complete"), Some(d1.as_str()))
        );
        assert!(recs.load(&format!("gc/{id}")).unwrap().is_some());

        tokio::time::timeout(Duration::from_secs(3), async {
            assert_eq!(srv.blob("shared", b"second durable layer").await, d2);
            let empty = srv.blob("shared", b"").await;
            let m = manifest(&empty, 0, &d1, body.len(), None);
            assert_eq!(srv.put_manifest("shared", "tag", &m).await.status, 201);
            assert_eq!(srv.del(&format!("/v2/shared/blobs/{d2}")).await.status, 202);
        })
        .await
        .expect("cleanup retained repo lock");
        assert!(!pending.is_finished());
        gate.release();
        assert_eq!(pending.await.unwrap().status, 201);
        assert_eq!(srv.put(&first_target, &[]).await.status, 201);
        assert_eq!(
            (
                ctl(recs.as_ref()).0,
                ctl(recs.as_ref()).1 - srv.gateway.leased_spool_bytes()
            ),
            (0, body.len() as u64)
        );
        assert!(recs.load(&format!("gc/{id}")).unwrap().is_some());
        srv.stop().await;

        // 2. Lost committed replies during freeze & cleanup resolve once without quota drift.
        let frec = Arc::new(LostReplies {
            inner: p.protocol_records("fault-state").unwrap(),
            remaining: AtomicUsize::new(3),
        });
        let fobj = p.tenant_protocol_objects("fault-blobs").unwrap();
        let fsrv = Running::with_stores(fobj, frec.clone(), |_| {}).await;
        let tgt = param(&fsrv.begin("faults").await, "digest", &digest(&fault_body));
        assert_eq!(fsrv.put(&tgt, &fault_body).await.status, 201);
        assert_eq!(frec.remaining.load(Ordering::Acquire), 0);
        let gen0 = p.raw_store().generation().unwrap();
        assert_eq!(fsrv.put(&tgt, &[]).await.status, 201);
        assert_eq!(p.raw_store().generation().unwrap(), gen0);
        assert_eq!(
            (
                ctl(frec.as_ref()).0,
                ctl(frec.as_ref()).1 - fsrv.gateway.leased_spool_bytes()
            ),
            (0, 0)
        );
        for pfx in ["gc/", "part/", "intent/"] {
            assert!(frec.list(pfx, None, 128).unwrap().keys.is_empty());
        }
        fsrv.stop().await;
        assert_eq!(ctl(frec.as_ref()), (0, 0));
    }

    // 3. Reopen verifies lost-reply durability, recovers failed GC cleanup, and zero-commit retry.
    let p = pool::Pool::open(&[img], volume::Limits::default()).unwrap();
    assert_eq!(
        ctl(p.protocol_records("fault-state").unwrap().as_ref()).1,
        0
    );
    let fobj = p.tenant_protocol_objects("fault-blobs").unwrap();
    let fk = format!(
        "r/{}/blobs/{}",
        model::hex::encode(b"faults"),
        &digest(&fault_body)[7..]
    );
    let obj = fobj.head_object(DATASET, &fk).unwrap();
    let mut got = Vec::new();
    fobj.get_range(&obj, 0, obj.size, &mut got).unwrap();
    assert_eq!(got, fault_body);

    let srv = Running::start(&p).await;
    let recs = p.protocol_records("registry-state").unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !recs.list("gc/", None, 128).unwrap().keys.is_empty() || ctl(recs.as_ref()) != (0, 0)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("restart cleanup must recover gc marker and flush spool lease");
    assert_eq!(ctl(recs.as_ref()), (0, 0));
    let gen0 = p.raw_store().generation().unwrap();
    assert_eq!(srv.put(&first_target, &[]).await.status, 201);
    assert_eq!(p.raw_store().generation().unwrap(), gen0);
    assert_eq!(srv.get(&format!("/v2/shared/blobs/{d1}")).await.body, body);
    assert_eq!(
        srv.head(&format!("/v2/shared/blobs/{d2}")).await.status,
        404
    );
    assert_eq!(srv.get("/v2/shared/manifests/tag").await.status, 200);
    srv.stop().await;
}
