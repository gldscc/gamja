pub mod namespace;

#[cfg(feature = "control")]
pub use namespace::state_namespace_access;
pub use namespace::{
    AUTHZ_RESOURCE_STATE_NS, AUTHZ_STATE_NS, IDENTITY_STATE_NS, NFS_STATE_NS_PREFIX,
    REGISTRY_STATE_NS, S3_STATE_NS, STATE_NAMESPACES, StateNamespaceSpec, WEB_MULTIPART_STATE_NS,
    WEBDAV_LOCKS_STATE_NS, lookup_state_namespace, state_namespace_access_by_role_name,
    validate_state_namespace,
};

use model::Result;
use std::sync::Arc;

/// Immutable owned result. A native backend retains its reservation through the final clone/slice.
/// Domain-decoded objects and explicit caller copies are separate allocations, not covered by it.
pub type StateValue = bytes::Bytes;

pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_STATE_BATCH: usize = 128;
pub const MAX_ATOMIC_STATE_BYTES: usize = 60 * 1024;
pub const MAX_STATE_MUTATIONS: usize = 32;
pub const MAX_STATE_KEY_BYTES: usize = 7936;

#[derive(Debug, Clone, Copy)]
pub enum StateCondition {
    Any,
    Missing,
    Revision(model::ChunkId),
}
#[derive(Debug, Clone)]
pub struct StateMutation {
    pub key: String,
    pub condition: StateCondition,
    pub value: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct StatePage {
    pub keys: Vec<String>,
    pub next_cursor: Option<String>,
}

pub type RecordLookup<'a> = dyn Fn(&str) -> Result<Option<StateValue>> + 'a;
pub type RecordVisit<'a> = dyn FnMut(&RecordLookup<'_>) -> Result<()> + 'a;

/// Protocol records owned by the same storage authority as user data.
/// A successful save is durable; no filesystem namespace is part of this contract.
pub trait StateStore: Send + Sync {
    /// Native results own their byte reservation until the last backing-buffer owner drops.
    /// Cloning/slicing shares that charge; no Snapshot or I/O permit is retained by the result.
    /// Verified empty results may use a static empty value. Domain decoding and explicit copies
    /// allocate separately; this contract does not account for those objects or promise RSS.
    fn load(&self, key: &str) -> Result<Option<StateValue>>;
    /// Load multiple records in input order.
    ///
    /// Remote clients override this with batched inline reads (`CMD 55`), while the default
    /// implementation falls back to sequential [`StateStore::load`] calls.
    fn load_batch(&self, keys: &[&str]) -> Result<Vec<Option<StateValue>>> {
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            out.push(self.load(key)?);
        }
        Ok(out)
    }
    /// Visit bounded inline records in one read view where the backend supports snapshots.
    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        visit(&|key| self.load(key))
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()>;
    fn remove(&self, key: &str) -> Result<()>;
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage>;
    /// Atomic small-record CAS batch. Check every condition before changing any key.
    fn apply(&self, changes: &[StateMutation]) -> Result<()>;
}

macro_rules! forward_state_store {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl<T: StateStore + ?Sized> StateStore for $ty {
                fn load(&self, key: &str) -> Result<Option<StateValue>> {
                    (**self).load(key)
                }
                fn load_batch(&self, keys: &[&str]) -> Result<Vec<Option<StateValue>>> {
                    (**self).load_batch(keys)
                }
                fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
                    (**self).read_inline(visit)
                }
                fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
                    (**self).save(key, bytes)
                }
                fn remove(&self, key: &str) -> Result<()> {
                    (**self).remove(key)
                }
                fn list(
                    &self,
                    prefix: &str,
                    after: Option<&str>,
                    limit: usize,
                ) -> Result<StatePage> {
                    (**self).list(prefix, after, limit)
                }
                fn apply(&self, changes: &[StateMutation]) -> Result<()> {
                    (**self).apply(changes)
                }
            }
        )+
    };
}

forward_state_store!(&T, Box<T>, Arc<T>);

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DefaultBatchStore {
        load_calls: AtomicUsize,
    }

    impl StateStore for DefaultBatchStore {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            self.load_calls.fetch_add(1, Ordering::Relaxed);
            Ok(match key {
                "a" => Some(StateValue::from_static(b"1")),
                "b" => Some(StateValue::from_static(b"2")),
                _ => None,
            })
        }
        fn save(&self, _: &str, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn remove(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }
        fn apply(&self, _: &[StateMutation]) -> Result<()> {
            Ok(())
        }
    }

    struct OverrideBatchStore {
        load_calls: AtomicUsize,
        batch_calls: AtomicUsize,
    }

    impl StateStore for OverrideBatchStore {
        fn load(&self, _: &str) -> Result<Option<StateValue>> {
            self.load_calls.fetch_add(1, Ordering::Relaxed);
            Ok(None)
        }
        fn load_batch(&self, keys: &[&str]) -> Result<Vec<Option<StateValue>>> {
            self.batch_calls.fetch_add(1, Ordering::Relaxed);
            Ok(keys
                .iter()
                .map(|k| Some(StateValue::copy_from_slice(k.as_bytes())))
                .collect())
        }
        fn save(&self, _: &str, _: &[u8]) -> Result<()> {
            Ok(())
        }
        fn remove(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }
        fn apply(&self, _: &[StateMutation]) -> Result<()> {
            Ok(())
        }
    }

    fn call_generic_batch<S: StateStore>(store: &S, keys: &[&str]) -> Vec<Option<StateValue>> {
        store.load_batch(keys).unwrap()
    }

    #[test]
    fn default_load_batch_preserves_order_and_handles_empty() {
        let store = DefaultBatchStore {
            load_calls: AtomicUsize::new(0),
        };
        assert!(store.load_batch(&[]).unwrap().is_empty());
        assert_eq!(store.load_calls.load(Ordering::Relaxed), 0);

        let vals = store.load_batch(&["b", "missing", "a"]).unwrap();
        assert_eq!(
            vals,
            vec![
                Some(StateValue::from_static(b"2")),
                None,
                Some(StateValue::from_static(b"1")),
            ]
        );
        assert_eq!(store.load_calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn blanket_impls_forward_load_batch_override() {
        let inner = OverrideBatchStore {
            load_calls: AtomicUsize::new(0),
            batch_calls: AtomicUsize::new(0),
        };
        let r: &OverrideBatchStore = &inner;
        let out_ref = call_generic_batch(&r, &["k1", "k2"]);
        assert_eq!(out_ref.len(), 2);
        assert_eq!(inner.load_calls.load(Ordering::Relaxed), 0);
        assert_eq!(inner.batch_calls.load(Ordering::Relaxed), 1);

        let boxed: Box<dyn StateStore> = Box::new(OverrideBatchStore {
            load_calls: AtomicUsize::new(0),
            batch_calls: AtomicUsize::new(0),
        });
        let out_box = call_generic_batch(&boxed, &["x"]);
        assert_eq!(out_box, vec![Some(StateValue::from_static(b"x"))]);

        let arc = Arc::new(OverrideBatchStore {
            load_calls: AtomicUsize::new(0),
            batch_calls: AtomicUsize::new(0),
        });
        let dyn_arc: Arc<dyn StateStore> = arc.clone();
        let out_arc = call_generic_batch(&dyn_arc, &["y", "z"]);
        assert_eq!(
            out_arc,
            vec![
                Some(StateValue::from_static(b"y")),
                Some(StateValue::from_static(b"z")),
            ]
        );
        assert_eq!(arc.load_calls.load(Ordering::Relaxed), 0);
        assert_eq!(arc.batch_calls.load(Ordering::Relaxed), 1);
    }
}
