use super::*;
use auth::user::storage::{Binding, Directory, MoveOutcome, Node, Share, Storage};
use contracts::{StateCondition, StateMutation, StatePage};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{Condvar, Mutex},
};
struct Unused;
fn unused<T>() -> Result<T> {
    Err(Error::InvalidArgument("unused data operation"))
}
impl Storage for Unused {
    fn shares(&self) -> Vec<Share> {
        Vec::new()
    }
    fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
        unused()
    }
    fn stat(&self, _: &str, _: &str) -> Result<Node> {
        unused()
    }
    fn download(&self, _: &str, _: &str, _: &str, _: &mut dyn Write) -> Result<()> {
        unused()
    }
    fn upload(&self, _: &str, _: &str, _: &mut dyn Read) -> Result<Node> {
        unused()
    }
    fn replace(&self, _: &str, _: &str, _: &str, _: &mut dyn Read, _: &str) -> Result<Node> {
        unused()
    }
    fn mkdir(&self, _: &str, _: &str) -> Result<()> {
        unused()
    }
    fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
        unused()
    }
    fn copy(&self, _: &str, _: &str, _: &str, _: &str, _: &str, _: &AtomicBool) -> Result<Node> {
        unused()
    }
    fn move_item(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &AtomicBool,
    ) -> Result<MoveOutcome> {
        unused()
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
}
impl Records {
    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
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
    fn list(&self, p: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let names = self
            .rows
            .lock()
            .unwrap()
            .keys()
            .filter(|s| s.starts_with(p) && after.is_none_or(|a| s.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect::<Vec<_>>();
        let more = names.len() > limit;
        let keys = names.into_iter().take(limit).collect::<Vec<_>>();
        Ok(StatePage {
            next_cursor: more.then(|| keys.last().unwrap().clone()),
            keys,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        if self.fail_apply.load(Ordering::Acquire) {
            return Err(Error::Backend("injected apply failure".into()));
        }
        if changes
            .iter()
            .any(|c| c.key.starts_with("l/") && c.value.is_some())
            && self.pause.swap(false, Ordering::AcqRel)
        {
            self.entered.notify_one();
            let lock = self.released.lock().unwrap();
            let _guard = self.changed.wait_while(lock, |v| !*v).unwrap();
        }
        let mut rows = self.rows.lock().unwrap();
        for change in changes {
            let old = rows.get(&change.key);
            let valid = match change.condition {
                StateCondition::Any => true,
                StateCondition::Missing => old.is_none(),
                StateCondition::Revision(r) => {
                    old.is_some_and(|b| model::ChunkId::from_bytes(b) == r)
                }
            };
            if !valid {
                return Err(Error::Conflict("record changed".into()));
            }
        }
        for c in changes {
            if let Some(value) = &c.value {
                rows.insert(c.key.clone(), value.clone());
            } else {
                rows.remove(&c.key);
            }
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
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_lock_keeps_actual_worker_serialization_until_the_record_commits() {
    let records = Arc::new(Records::default());
    records.pause.store(true, Ordering::Release);
    let _cleanup = Release(records.clone());
    let gateway = Gateway::new(Arc::new(Unused), records.clone(), Config::default()).unwrap();
    let scope = request::test_scope(gateway.0.clone(), "owner");
    let first = Locks::new(scope.clone());
    let task = tokio::spawn(async move {
        first
            .lock(
                &DavPath::new("/file").unwrap(),
                Some("owner"),
                None,
                Some(Duration::from_secs(60)),
                false,
                false,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), records.entered.notified())
        .await
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let second = Locks::new(scope);
    let next = tokio::spawn(async move {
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
        !next.is_finished(),
        "a cancelled response must not release the actual writer guard"
    );
    records.release();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), next)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    let control = load::<Control>(records.as_ref(), "control")
        .unwrap()
        .unwrap();
    assert_eq!(control.count, 1);
    assert_eq!(records.list("l/", None, 256).unwrap().keys.len(), 1);
    gateway.quiesce(Duration::from_secs(3)).await.unwrap();
}
#[tokio::test]
async fn tokens_are_owner_bound_expiry_is_finite_and_failed_capacity_never_claims_a_lock() {
    let records = Arc::new(Records::default());
    let g = Gateway::new(Arc::new(Unused), records.clone(), Config::default()).unwrap();
    let a = Locks::new(request::test_scope(g.0.clone(), "a"));
    let b = Locks::new(request::test_scope(g.0.clone(), "b"));
    let p = DavPath::new("/folder").unwrap();
    let lock = a
        .lock(&p, Some("a"), None, None, false, true)
        .await
        .unwrap();
    assert_eq!(lock.timeout.unwrap().as_secs(), 600);
    assert!(b.unlock(&p, &lock.token).await.is_err());
    assert!(b.refresh(&p, &lock.token, None).await.is_err());
    assert!(
        b.check(
            &DavPath::new("/folder/child").unwrap(),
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
            &DavPath::new("/folder/child").unwrap(),
            Some("a"),
            false,
            false,
            std::slice::from_ref(&lock.token)
        )
        .await
        .is_ok()
    );
    a.unlock(&p, &lock.token).await.unwrap();
    records
        .save(
            "control",
            &encode(&Control {
                count: MAX_LOCKS,
                after: None,
            })
            .unwrap(),
        )
        .unwrap();
    assert!(
        a.lock(&p, Some("a"), None, None, false, false)
            .await
            .is_err()
    );
}
fn scope_with_binding(state: Arc<State>, owner: &str, binding_id: &str) -> Arc<Scope> {
    let mut scope = request::test_scope(state, owner);
    Arc::get_mut(&mut scope).unwrap().binding = Arc::new(Binding {
        id: binding_id.into(),
        lease: Arc::new(()),
    });
    scope
}
fn seed_record(records: &Records, locks: &Locks, index: usize, path: &str, expires: u64) -> String {
    let token = format!("urn:uuid:00000000-0000-4000-8000-{index:012x}");
    let key = locks.key(&token).unwrap();
    let record = Record {
        path: path.into(),
        token: token.clone(),
        principal: "owner".into(),
        owner: None,
        expires,
        shared: false,
        deep: false,
    };
    records.save(&key, &encode(&record).unwrap()).unwrap();
    token
}
#[test]
fn cached_prefix_matches_encoded_binding_ids_without_reallocation() {
    let records = Arc::new(Records::default());
    let gateway = Gateway::new(Arc::new(Unused), records, Config::default()).unwrap();
    let cases = [
        ("1", "l/1/"),
        ("share-alpha_9", "l/share%2Dalpha%5F9/"),
        ("a/b c&d=1?x", "l/a%2Fb%20c%26d%3D1%3Fx/"),
        (
            "한글:바인딩",
            "l/%ED%95%9C%EA%B8%80%3A%EB%B0%94%EC%9D%B8%EB%94%A9/",
        ),
        ("", "l//"),
    ];
    for (binding_id, expected) in cases {
        let locks = Locks::new(scope_with_binding(gateway.0.clone(), "owner", binding_id));
        let first = locks.prefix();
        let second = locks.prefix();
        assert_eq!(first, expected);
        assert!(std::ptr::eq(first, second));
        assert_eq!(first.as_ptr(), second.as_ptr());

        let cloned = locks.clone();
        assert_eq!(cloned.prefix(), expected);
        assert!(std::ptr::eq(first, cloned.prefix()));

        let key = locks
            .key("urn:uuid:00000000-0000-4000-8000-000000000001")
            .unwrap();
        assert_eq!(
            key,
            format!("{expected}00000000-0000-4000-8000-000000000001")
        );
    }
}
#[tokio::test]
async fn scan_lazily_prunes_expired_locks_and_preserves_active_locks() {
    let records = Arc::new(Records::default());
    let gateway = Gateway::new(Arc::new(Unused), records.clone(), Config::default()).unwrap();
    let locks = Locks::new(scope_with_binding(gateway.0.clone(), "owner", "share/1"));
    let other = Locks::new(scope_with_binding(gateway.0.clone(), "owner", "share/2"));

    let expired_a = locks
        .lock(
            &DavPath::new("/exp-a").unwrap(),
            Some("owner"),
            None,
            None,
            false,
            false,
        )
        .await
        .unwrap();
    let active_a = locks
        .lock(
            &DavPath::new("/act-a").unwrap(),
            Some("owner"),
            None,
            None,
            false,
            false,
        )
        .await
        .unwrap();
    let expired_b = locks
        .lock(
            &DavPath::new("/exp-b").unwrap(),
            Some("owner"),
            None,
            None,
            false,
            false,
        )
        .await
        .unwrap();
    let active_b = locks
        .lock(
            &DavPath::new("/act-b").unwrap(),
            Some("owner"),
            None,
            None,
            false,
            false,
        )
        .await
        .unwrap();
    let other_expired = other
        .lock(
            &DavPath::new("/other").unwrap(),
            Some("owner"),
            None,
            None,
            false,
            false,
        )
        .await
        .unwrap();

    let past = now().saturating_sub(10);
    for token in [&expired_a.token, &expired_b.token] {
        let key = locks.key(token).unwrap();
        let mut rec = load::<Record>(records.as_ref(), &key).unwrap().unwrap();
        rec.expires = past;
        records.save(&key, &encode(&rec).unwrap()).unwrap();
    }
    let other_key = other.key(&other_expired.token).unwrap();
    let mut other_rec = load::<Record>(records.as_ref(), &other_key)
        .unwrap()
        .unwrap();
    other_rec.expires = past;
    records
        .save(&other_key, &encode(&other_rec).unwrap())
        .unwrap();

    let scanned = locks.scan().await.unwrap();
    let mut paths = scanned.iter().map(|r| r.path.as_str()).collect::<Vec<_>>();
    paths.sort_unstable();
    assert_eq!(paths, vec!["act-a", "act-b"]);

    assert!(
        records
            .load(&locks.key(&expired_a.token).unwrap())
            .unwrap()
            .is_none()
    );
    assert!(
        records
            .load(&locks.key(&expired_b.token).unwrap())
            .unwrap()
            .is_none()
    );
    assert!(
        records
            .load(&locks.key(&active_a.token).unwrap())
            .unwrap()
            .is_some()
    );
    assert!(
        records
            .load(&locks.key(&active_b.token).unwrap())
            .unwrap()
            .is_some()
    );
    assert!(records.load(&other_key).unwrap().is_some());

    let control = load::<Control>(records.as_ref(), "control")
        .unwrap()
        .unwrap();
    assert_eq!(control.count, 3);
    gateway.quiesce(Duration::from_secs(3)).await.unwrap();
}
#[tokio::test]
async fn scan_lazy_prune_respects_bound_cas_and_handles_cleanup_errors() {
    let records = Arc::new(Records::default());
    let gateway = Gateway::new(Arc::new(Unused), records.clone(), Config::default()).unwrap();
    let locks = Locks::new(scope_with_binding(gateway.0.clone(), "owner", "bounded"));

    let total_expired = MAX_PRUNE_PER_SCAN + 5;
    let past = now().saturating_sub(10);
    let future = now() + 600;
    for i in 1..=total_expired {
        seed_record(&records, &locks, i, &format!("exp/{i}"), past);
    }
    let active_token = seed_record(&records, &locks, total_expired + 1, "active", future);
    records
        .save(
            "control",
            &encode(&Control {
                count: (total_expired + 1) as u64,
                after: None,
            })
            .unwrap(),
        )
        .unwrap();

    let first = locks.scan().await.unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].token, active_token);
    assert_eq!(
        records.list(locks.prefix(), None, 128).unwrap().keys.len(),
        6
    );
    assert_eq!(
        load::<Control>(records.as_ref(), "control")
            .unwrap()
            .unwrap()
            .count,
        6
    );

    let refreshed_token = format!(
        "urn:uuid:00000000-0000-4000-8000-{:012x}",
        total_expired + 2
    );
    let refreshed_key = locks.key(&refreshed_token).unwrap();
    seed_record(&records, &locks, total_expired + 2, "refreshed", future);
    records
        .save(
            "control",
            &encode(&Control {
                count: 7,
                after: None,
            })
            .unwrap(),
        )
        .unwrap();
    prune_expired(records.as_ref(), std::slice::from_ref(&refreshed_key)).unwrap();
    assert!(records.load(&refreshed_key).unwrap().is_some());
    assert_eq!(
        load::<Control>(records.as_ref(), "control")
            .unwrap()
            .unwrap()
            .count,
        7
    );

    records.fail_apply.store(true, Ordering::Release);
    let resilient = locks.scan().await.unwrap();
    assert_eq!(resilient.len(), 2);
    assert_eq!(
        records.list(locks.prefix(), None, 128).unwrap().keys.len(),
        7
    );

    records.fail_apply.store(false, Ordering::Release);
    let second = locks.scan().await.unwrap();
    assert_eq!(second.len(), 2);
    assert_eq!(
        records.list(locks.prefix(), None, 128).unwrap().keys.len(),
        2
    );
    assert_eq!(
        load::<Control>(records.as_ref(), "control")
            .unwrap()
            .unwrap()
            .count,
        2
    );

    seed_record(&records, &locks, total_expired + 3, "underflow", past);
    records
        .save(
            "control",
            &encode(&Control {
                count: 0,
                after: None,
            })
            .unwrap(),
        )
        .unwrap();
    let underflow_safe = locks.scan().await.unwrap();
    assert_eq!(underflow_safe.len(), 2);
    gateway.quiesce(Duration::from_secs(3)).await.unwrap();
}

#[test]
fn covers_preserves_root_and_exact_segment_prefix_semantics() {
    // Share root ("") covers itself always and descendants only when deep=true.
    assert!(covers("", "", false));
    assert!(covers("", "", true));
    assert!(!covers("", "a", false));
    assert!(covers("", "a", true));
    assert!(covers("", "a/b/c", true));

    // Exact match holds regardless of depth.
    assert!(covers("dir", "dir", false));
    assert!(covers("dir", "dir", true));
    assert!(covers("dir/sub", "dir/sub", false));

    // Nested descendants match only when deep=true.
    assert!(!covers("dir", "dir/file", false));
    assert!(covers("dir", "dir/file", true));
    assert!(covers("dir", "dir/sub/file", true));
    assert!(covers("dir/sub", "dir/sub/file", true));

    // Sibling paths sharing a string prefix must not match.
    assert!(!covers("dir", "dir2", true));
    assert!(!covers("dir", "dir2/file", true));
    assert!(!covers("dir/sub", "dir/sub2", true));
    assert!(!covers("dir/sub", "dir/sub2/file", true));
    assert!(!covers("dir/sub", "dir", true));
    assert!(!covers("dir", "", true));
}
