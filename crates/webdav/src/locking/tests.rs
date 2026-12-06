#![allow(clippy::disallowed_types)]
use super::*;
use auth::user::storage::{Binding, Directory, MoveOutcome, Node, Share, Storage};
use contracts::{StateCondition, StateMutation, StatePage};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{Condvar, Mutex},
};

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { Err(Error::InvalidArgument("unused".into())) })*
    };
}
struct Unused;
impl Storage for Unused {
    fn shares(&self) -> Vec<Share> {
        vec![]
    }
    stubs! {
        fn list(&str, &str, Option<&str>, usize) -> Result<Directory>;
        fn stat(&str, &str) -> Result<Node>;
        fn download(&str, &str, &str, &mut dyn Write) -> Result<()>;
        fn upload(&str, &str, &mut dyn Read) -> Result<Node>;
        fn replace(&str, &str, &str, &mut dyn Read, &str) -> Result<Node>;
        fn mkdir(&str, &str) -> Result<()>;
        fn delete(&str, &str, &str) -> Result<()>;
        fn copy(&str, &str, &str, &str, &str, &AtomicBool) -> Result<Node>;
        fn move_item(&str, &str, &str, &str, &str, &AtomicBool) -> Result<MoveOutcome>;
    }
}

#[derive(Default)]
struct Records {
    rows: Mutex<BTreeMap<String, Vec<u8>>>,
    pause: AtomicBool,
    fail_apply: AtomicBool,
    entered: tokio::sync::Notify,
    released: Mutex<bool>,
    changed: Condvar,
    race_barrier: Mutex<Option<Arc<OneShotBarrier>>>,
}
struct OneShotBarrier {
    remaining: std::sync::atomic::AtomicUsize,
    barrier: std::sync::Barrier,
}
impl OneShotBarrier {
    fn new(parties: usize) -> Arc<Self> {
        Arc::new(Self {
            remaining: std::sync::atomic::AtomicUsize::new(parties),
            barrier: std::sync::Barrier::new(parties),
        })
    }
    fn wait(&self) {
        if self
            .remaining
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            self.barrier.wait();
        }
    }
}
impl Records {
    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }
    fn set_control(&self, count: u64) {
        self.save("control", &encode(&Control { count, after: None }).unwrap())
            .unwrap();
    }
    fn count(&self) -> u64 {
        load::<Control>(self, "control").unwrap().unwrap().count
    }
}
impl StateStore for Records {
    fn load(&self, k: &str) -> Result<Option<contracts::StateValue>> {
        Ok(self.rows.lock().unwrap().get(k).cloned().map(Into::into))
    }
    fn save(&self, k: &str, v: &[u8]) -> Result<()> {
        self.rows.lock().unwrap().insert(k.into(), v.into());
        Ok(())
    }
    fn remove(&self, k: &str) -> Result<()> {
        self.rows.lock().unwrap().remove(k);
        Ok(())
    }
    fn list(&self, p: &str, after: Option<&str>, lim: usize) -> Result<StatePage> {
        let mut keys: Vec<_> = self
            .rows
            .lock()
            .unwrap()
            .keys()
            .filter(|s| s.starts_with(p) && after.is_none_or(|a| s.as_str() > a))
            .take(lim + 1)
            .cloned()
            .collect();
        let more = keys.len() > lim;
        keys.truncate(lim);
        Ok(StatePage {
            next_cursor: more.then(|| keys.last().unwrap().clone()),
            keys,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        if self.fail_apply.load(Ordering::Acquire) {
            return Err(Error::backend_message("injected"));
        }
        if changes
            .iter()
            .any(|c| c.key.starts_with("l/") && c.value.is_some())
        {
            let barrier = self.race_barrier.lock().unwrap().clone();
            if let Some(barrier) = barrier {
                barrier.wait();
            }
            if self.pause.swap(false, Ordering::AcqRel) {
                self.entered.notify_one();
                let _g = self
                    .changed
                    .wait_while(self.released.lock().unwrap(), |v| !*v)
                    .unwrap();
            }
        }
        let mut rows = self.rows.lock().unwrap();
        for c in changes {
            let ok = match c.condition {
                StateCondition::Any => true,
                StateCondition::Missing => !rows.contains_key(&c.key),
                StateCondition::Revision(r) => rows
                    .get(&c.key)
                    .is_some_and(|b| model::ChunkId::from_bytes(b) == r),
            };
            if !ok {
                return Err(Error::Conflict("changed".into()));
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => rows.insert(c.key.clone(), v.clone()),
                None => rows.remove(&c.key),
            };
        }
        Ok(())
    }
}
struct Release(Arc<Records>);
impl Drop for Release {
    fn drop(&mut self) {
        self.0.release();
    }
}

fn gw(r: &Arc<Records>) -> Gateway {
    Gateway::new(Arc::new(Unused), r.clone(), Config::default()).unwrap()
}
fn bound(g: &Gateway, owner: &str, id: &str) -> Locks {
    let mut s = request::test_scope(g.0.clone(), owner);
    Arc::get_mut(&mut s).unwrap().set_binding(Arc::new(Binding {
        id: id.into(),
        lease: Arc::new(()),
    }));
    Locks::new(s)
}
async fn acq(l: &Locks, path: &str, owner: &str, ttl: Option<u64>, deep: bool) -> DavLock {
    l.lock(
        &DavPath::new(path).unwrap(),
        Some(owner),
        None,
        ttl.map(Duration::from_secs),
        false,
        deep,
    )
    .await
    .unwrap()
}
fn seed(r: &Records, l: &Locks, idx: usize, path: &str, expires: u64) -> String {
    let token = format!("urn:uuid:00000000-0000-4000-8000-{idx:012x}");
    let rec = Record {
        path: path.into(),
        token: token.clone(),
        principal: "owner".into(),
        owner: None,
        expires,
        shared: false,
        deep: false,
    };
    r.save(&l.key(&token).unwrap(), &encode(&rec).unwrap())
        .unwrap();
    token
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_lock_keeps_actual_worker_serialization_until_the_record_commits() {
    let r = Arc::new(Records::default());
    r.pause.store(true, Ordering::Release);
    let _cleanup = Release(r.clone());
    let g = gw(&r);
    let scope = request::test_scope(g.0.clone(), "owner");
    let first = Locks::new(scope.clone());
    let t1 = tokio::spawn(async move { acq(&first, "/file", "owner", Some(60), false).await });
    tokio::time::timeout(Duration::from_secs(3), r.entered.notified())
        .await
        .unwrap();
    t1.abort();
    assert!(t1.await.unwrap_err().is_cancelled());

    let second = Locks::new(scope);
    let t2 = tokio::spawn(async move {
        second
            .lock(
                &DavPath::new("/file").unwrap(),
                Some("owner"),
                None,
                None,
                false,
                false,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !t2.is_finished(),
        "cancelled response must not release writer guard"
    );
    r.release();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), t2)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert_eq!(
        (r.count(), r.list("l/", None, 256).unwrap().keys.len()),
        (1, 1)
    );
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test]
async fn locks_owner_expiry_prefix_covers_and_lazy_pruning() {
    let r = Arc::new(Records::default());
    let g = gw(&r);
    // 1. Owner binding, finite timeout, capacity limit.
    let (a, b) = (
        Locks::new(request::test_scope(g.0.clone(), "a")),
        Locks::new(request::test_scope(g.0.clone(), "b")),
    );
    let (p, child) = (
        DavPath::new("/folder").unwrap(),
        DavPath::new("/folder/child").unwrap(),
    );
    let lock = acq(&a, "/folder", "a", None, true).await;
    assert_eq!(lock.timeout.unwrap().as_secs(), 600);
    assert!(
        b.unlock(&p, &lock.token).await.is_err() && b.refresh(&p, &lock.token, None).await.is_err()
    );
    assert!(
        b.check(
            &child,
            Some("b"),
            true,
            false,
            std::slice::from_ref(&lock.token)
        )
        .await
        .is_err()
    );
    assert!(
        a.check(
            &child,
            Some("a"),
            false,
            false,
            std::slice::from_ref(&lock.token)
        )
        .await
        .is_ok()
    );
    a.unlock(&p, &lock.token).await.unwrap();
    r.set_control(MAX_LOCKS);
    assert!(
        a.lock(&p, Some("a"), None, None, false, false)
            .await
            .is_err()
    );
    r.set_control(0);

    // 2. Cached prefix escaping and covers() path boundary semantics.
    for (id, exp) in [
        ("1", "l/1/"),
        ("a/b c&d=1?x", "l/a%2Fb%20c%26d%3D1%3Fx/"),
        (
            "한글:바인딩",
            "l/%ED%95%9C%EA%B8%80%3A%EB%B0%94%EC%9D%B8%EB%94%A9/",
        ),
        ("", "l//"),
    ] {
        let l = bound(&g, "owner", id);
        assert!(l.prefix() == exp && std::ptr::eq(l.prefix(), l.clone().prefix()));
        assert_eq!(
            l.key("urn:uuid:00000000-0000-4000-8000-000000000001")
                .unwrap(),
            format!("{exp}00000000-0000-4000-8000-000000000001")
        );
    }
    for (x, y, deep, exp) in [
        ("", "a", false, false),
        ("", "a/b", true, true),
        ("dir", "dir", false, true),
        ("dir", "dir/f", false, false),
        ("dir", "dir/sub/f", true, true),
        ("dir", "dir2/f", true, false),
        ("dir/sub", "dir", true, false),
    ] {
        assert_eq!(covers(x, y, deep), exp);
    }

    // 3. Lazy pruning, scope isolation, bounded batch, CAS on refreshed lock, apply error & underflow safety.
    let (l, other, past, future) = (
        bound(&g, "owner", "share/1"),
        bound(&g, "owner", "share/2"),
        now().saturating_sub(10),
        now() + 600,
    );
    let (ea, aa, eb, ab, oe) = (
        acq(&l, "/exp-a", "owner", None, false).await,
        acq(&l, "/act-a", "owner", None, false).await,
        acq(&l, "/exp-b", "owner", None, false).await,
        acq(&l, "/act-b", "owner", None, false).await,
        acq(&other, "/other", "owner", None, false).await,
    );
    for (lk, tok) in [(&l, &ea.token), (&l, &eb.token), (&other, &oe.token)] {
        let k = lk.key(tok).unwrap();
        let mut rec = load::<Record>(r.as_ref(), &k).unwrap().unwrap();
        rec.expires = past;
        r.save(&k, &encode(&rec).unwrap()).unwrap();
    }
    let mut paths: Vec<_> = l
        .scan()
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.path)
        .collect();
    paths.sort_unstable();
    assert_eq!(
        (paths, r.count()),
        (vec!["act-a".into(), "act-b".into()], 3)
    );
    assert!(
        r.load(&l.key(&ea.token).unwrap()).unwrap().is_none()
            && r.load(&l.key(&eb.token).unwrap()).unwrap().is_none()
    );
    assert!(
        r.load(&l.key(&aa.token).unwrap()).unwrap().is_some()
            && r.load(&l.key(&ab.token).unwrap()).unwrap().is_some()
    );
    assert!(r.load(&other.key(&oe.token).unwrap()).unwrap().is_some());

    let bl = bound(&g, "owner", "bounded");
    let total = MAX_PRUNE_PER_SCAN + 5;
    for i in 1..=total {
        seed(&r, &bl, i, &format!("exp/{i}"), past);
    }
    let active = seed(&r, &bl, total + 1, "active", future);
    r.set_control((total + 1) as u64);
    let first = bl.scan().await.unwrap();
    assert_eq!(
        (
            first.len(),
            first[0].token.as_str(),
            r.list(bl.prefix(), None, 128).unwrap().keys.len(),
            r.count()
        ),
        (1, active.as_str(), 6, 6)
    );

    let ref_key = bl
        .key(&seed(&r, &bl, total + 2, "refreshed", future))
        .unwrap();
    r.set_control(7);
    prune_expired(r.as_ref(), std::slice::from_ref(&ref_key)).unwrap();
    assert!(r.load(&ref_key).unwrap().is_some() && r.count() == 7);

    r.fail_apply.store(true, Ordering::Release);
    assert_eq!(
        (
            bl.scan().await.unwrap().len(),
            r.list(bl.prefix(), None, 128).unwrap().keys.len()
        ),
        (2, 7)
    );
    r.fail_apply.store(false, Ordering::Release);
    assert_eq!(
        (
            bl.scan().await.unwrap().len(),
            r.list(bl.prefix(), None, 128).unwrap().keys.len(),
            r.count()
        ),
        (2, 2, 2)
    );

    seed(&r, &bl, total + 3, "underflow", past);
    r.set_control(0);
    assert_eq!(bl.scan().await.unwrap().len(), 2);
    g.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn distributed_locks_enforce_cas_fencing_across_replicas_and_restarts() {
    let r = Arc::new(Records::default());
    let gw_a = gw(&r);
    let gw_b = gw(&r);

    // 1. Lock acquired on replica A is enforced on replica B (even after A shuts down).
    let la = bound(&gw_a, "alice", "share-1");
    let lb = bound(&gw_b, "alice", "share-1");
    let lb_bob = bound(&gw_b, "bob", "share-1");
    let doc = DavPath::new("/shared/doc.txt").unwrap();

    let lock = acq(&la, "/shared/doc.txt", "alice", Some(120), false).await;
    gw_a.quiesce(Duration::from_secs(2)).await.unwrap();
    drop(gw_a);

    assert_eq!(lb.discover(&doc).await.len(), 1);
    assert!(
        lb_bob
            .check(&doc, Some("bob"), false, false, &[])
            .await
            .is_err()
    );
    assert!(
        lb_bob
            .lock(&doc, Some("bob"), None, None, false, false)
            .await
            .is_err()
    );
    assert!(
        lb.check(
            &doc,
            Some("alice"),
            false,
            false,
            std::slice::from_ref(&lock.token)
        )
        .await
        .is_ok()
    );

    let refreshed = lb
        .refresh(&doc, &lock.token, Some(Duration::from_secs(300)))
        .await
        .unwrap();
    assert_eq!(refreshed.token, lock.token);
    lb.unlock(&doc, &lock.token).await.unwrap();
    assert_eq!(r.count(), 0);
    // Refresh after unlock must fail and never resurrect the lock.
    assert!(
        lb.refresh(&doc, &lock.token, Some(Duration::from_secs(300)))
            .await
            .is_err()
    );
    assert!(r.list("l/", None, 16).unwrap().keys.is_empty());

    // 2. Simultaneous conflicting lock race across two replicas: CAS fencing admits exactly one.
    let gw_1 = gw(&r);
    let gw_2 = gw(&r);
    let l1 = bound(&gw_1, "alice", "share-1");
    let l2 = bound(&gw_2, "bob", "share-1");
    *r.race_barrier.lock().unwrap() = Some(OneShotBarrier::new(2));

    let t1 = tokio::spawn(async move {
        l1.lock(
            &DavPath::new("/race/doc.txt").unwrap(),
            Some("alice"),
            None,
            Some(Duration::from_secs(60)),
            false,
            false,
        )
        .await
    });
    let t2 = tokio::spawn(async move {
        l2.lock(
            &DavPath::new("/race/doc.txt").unwrap(),
            Some("bob"),
            None,
            Some(Duration::from_secs(60)),
            false,
            false,
        )
        .await
    });
    let (res1, res2) = tokio::join!(t1, t2);
    *r.race_barrier.lock().unwrap() = None;
    let won = usize::from(res1.unwrap().is_ok()) + usize::from(res2.unwrap().is_ok());
    assert_eq!(won, 1, "exactly one replica must win exclusive lock");
    assert_eq!(r.count(), 1);

    // 3. Simultaneous non-conflicting lock race across two replicas: CAS retry commits both.
    let l1 = bound(&gw_1, "alice", "share-1");
    let l2 = bound(&gw_2, "bob", "share-1");
    *r.race_barrier.lock().unwrap() = Some(OneShotBarrier::new(2));
    let d1 = tokio::spawn(async move {
        l1.lock(
            &DavPath::new("/disjoint/a").unwrap(),
            Some("alice"),
            None,
            Some(Duration::from_secs(60)),
            false,
            false,
        )
        .await
    });
    let d2 = tokio::spawn(async move {
        l2.lock(
            &DavPath::new("/disjoint/b").unwrap(),
            Some("bob"),
            None,
            Some(Duration::from_secs(60)),
            false,
            false,
        )
        .await
    });
    let (dr1, dr2) = tokio::join!(d1, d2);
    *r.race_barrier.lock().unwrap() = None;
    assert!(dr1.unwrap().is_ok() && dr2.unwrap().is_ok());
    assert_eq!(r.count(), 3);

    gw_1.quiesce(Duration::from_secs(2)).await.unwrap();
    gw_2.quiesce(Duration::from_secs(2)).await.unwrap();
    gw_b.quiesce(Duration::from_secs(2)).await.unwrap();
}
