//! Replay-safe draining of durable KV-persisted slab release intents (`\x80slab/release-intent/v1/`).
#![forbid(unsafe_code)]

use contracts::slab::{
    SlabPort,
    release_intent::{RELEASE_INTENT_PREFIX, decode_release_intent_items},
};
use model::Result;
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Store};

const INTENT_DRAIN_BATCH: usize = 64;

/// Replay and delete all durable slab release intents persisted in `store`.
///
/// Extents are released idempotently via [`SlabPort::release_idempotent_batch`] **before**
/// deleting their intent keys so a crash or transient slab failure never leaks orphan CAS
/// references or double-releases shared extents.
pub(crate) fn drain_slab_release_intents(store: &Store, slab: &dyn SlabPort) -> Result<usize> {
    let mut released_total = 0usize;
    loop {
        let snap = store.snapshot()?;
        if !snap.may_contain_prefix(RELEASE_INTENT_PREFIX) {
            break;
        }
        let page = snap.scan_prefix(RELEASE_INTENT_PREFIX, None, INTENT_DRAIN_BATCH)?;
        if page.entries.is_empty() {
            break;
        }
        let mut items = Vec::new();
        let mut intent_keys = Vec::with_capacity(page.entries.len());
        for (key, value) in &page.entries {
            items.extend(decode_release_intent_items(key, value)?);
            intent_keys.push(key.clone());
        }
        drop(page);
        drop(snap);

        if !items.is_empty() {
            slab.release_idempotent_batch(&items)?;
            released_total = released_total.saturating_add(items.len());
        }
        let del_ops: Vec<KvOp<'_>> = intent_keys
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        store.commit_kv_ops(&del_ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
    }
    Ok(released_total)
}
