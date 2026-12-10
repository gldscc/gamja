use parking_lot::{Condvar, Mutex};
use std::collections::HashMap;

#[derive(Default)]
struct KeySlot {
    locked: bool,
    waiters: usize,
}

/// Exact per-key mutual-exclusion table without cross-key hash-stripe collisions.
///
/// Entries exist only while locked or waited on, bounding memory to active
/// concurrent callers (`<= storage_workers`).
#[derive(Default)]
pub(crate) struct KeyedLockTable {
    state: Mutex<HashMap<String, KeySlot>>,
    changed: Condvar,
}

pub(crate) struct KeyedLockGuard<'a> {
    table: &'a KeyedLockTable,
    key: String,
}

impl KeyedLockTable {
    pub(crate) fn lock(&self, key: &str) -> KeyedLockGuard<'_> {
        let mut map = self.state.lock();
        loop {
            if let Some(slot) = map.get_mut(key) {
                if !slot.locked {
                    slot.locked = true;
                    return KeyedLockGuard {
                        table: self,
                        key: key.to_owned(),
                    };
                }
                slot.waiters += 1;
                self.changed.wait(&mut map);
                if let Some(slot) = map.get_mut(key) {
                    slot.waiters -= 1;
                    if !slot.locked {
                        slot.locked = true;
                        return KeyedLockGuard {
                            table: self,
                            key: key.to_owned(),
                        };
                    }
                }
            } else {
                map.insert(
                    key.to_owned(),
                    KeySlot {
                        locked: true,
                        waiters: 0,
                    },
                );
                return KeyedLockGuard {
                    table: self,
                    key: key.to_owned(),
                };
            }
        }
    }

    pub(crate) fn try_lock(&self, key: &str) -> Option<KeyedLockGuard<'_>> {
        let mut map = self.state.lock();
        if let Some(slot) = map.get_mut(key) {
            if slot.locked {
                return None;
            }
            slot.locked = true;
            return Some(KeyedLockGuard {
                table: self,
                key: key.to_owned(),
            });
        }
        map.insert(
            key.to_owned(),
            KeySlot {
                locked: true,
                waiters: 0,
            },
        );
        Some(KeyedLockGuard {
            table: self,
            key: key.to_owned(),
        })
    }

    #[cfg(test)]
    pub(crate) fn active_entries(&self) -> usize {
        self.state.lock().len()
    }
}

impl Drop for KeyedLockGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.table.state.lock();
        if let Some(slot) = map.get_mut(&self.key) {
            slot.locked = false;
            if slot.waiters == 0 {
                map.remove(&self.key);
            } else {
                self.table.changed.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;
    use std::{sync::Arc, time::Duration};

    fn legacy_stripe(value: &str) -> usize {
        usize::from(sha2::Sha256::digest(value.as_bytes())[0]) % 64
    }

    fn colliding_pair() -> (String, String) {
        let first = "upload-0".to_owned();
        let target = legacy_stripe(&first);
        for i in 1..10_000 {
            let candidate = format!("upload-{i}");
            if legacy_stripe(&candidate) == target {
                return (first, candidate);
            }
        }
        panic!("expected a colliding 6-bit SHA-256 stripe within 10_000 candidates");
    }

    #[test]
    fn distinct_keys_with_colliding_sha256_stripe_never_block_each_other() {
        let (first, second) = colliding_pair();
        assert_ne!(first, second);
        assert_eq!(legacy_stripe(&first), legacy_stripe(&second));

        let table = KeyedLockTable::default();
        let g1 = table.lock(&first);
        assert!(table.try_lock(&first).is_none());

        // Under the legacy 64-stripe array, acquiring `second` while holding `first` deadlocked.
        let g2 = table
            .try_lock(&second)
            .expect("distinct key must not collide on hash stripe");
        assert_eq!(table.active_entries(), 2);
        drop(g2);

        let g2_blocking = table.lock(&second);
        assert_eq!(table.active_entries(), 2);
        drop(g2_blocking);
        drop(g1);
        assert_eq!(table.active_entries(), 0);
    }

    #[test]
    fn same_key_serializes_waiters_and_evicts_entries_on_drop() {
        let table = Arc::new(KeyedLockTable::default());
        let first = table.lock("shared-upload");
        assert!(table.try_lock("shared-upload").is_none());

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
        let waiter_table = Arc::clone(&table);
        let waiter = std::thread::spawn(move || {
            entered_tx.send(()).unwrap();
            let _guard = waiter_table.lock("shared-upload");
            acquired_tx.send(()).unwrap();
        });

        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        while table.state.lock().get("shared-upload").map(|s| s.waiters) != Some(1) {
            std::thread::yield_now();
        }
        assert!(matches!(
            acquired_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty)
        ));

        drop(first);
        acquired_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("waiter must acquire lock after holder drops");
        waiter.join().unwrap();
        assert_eq!(table.active_entries(), 0);
    }
}
