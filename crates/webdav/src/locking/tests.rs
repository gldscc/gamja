use super::*;
use auth::user::storage::{Directory, MoveOutcome, Node, Share, Storage};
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
    let first = Locks(scope.clone());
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
    let second = Locks(scope);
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
    let a = Locks(request::test_scope(g.0.clone(), "a"));
    let b = Locks(request::test_scope(g.0.clone(), "b"));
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
