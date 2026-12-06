//! Staged in-memory index deltas for O(1) incremental `PayloadIndex` and `MultiVectorIndex` updates.

use crate::engine::TableEngine;
use contracts::table::{TableId, TableKey};
use vector::PayloadValue;

#[derive(Clone, Debug)]
pub(crate) enum PayloadDeltaOp {
    Upsert {
        key: TableKey,
        comp_key: Vec<u8>,
        attrs: Vec<(String, PayloadValue)>,
    },
    Remove {
        comp_key: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct PayloadDelta {
    pub table_id: TableId,
    pub prev_ver: u64,
    pub new_ver: u64,
    pub doc_id: u32,
    pub op: PayloadDeltaOp,
}

#[derive(Clone, Debug)]
pub(crate) enum MultiVecDeltaOp {
    Upsert { tokens: Vec<Vec<f32>> },
    Remove,
}

#[derive(Clone, Debug)]
pub(crate) struct MultiVecDelta {
    pub table_id: TableId,
    pub mv_id: u32,
    pub prev_ver: u64,
    pub new_ver: u64,
    pub doc_id: u32,
    pub op: MultiVecDeltaOp,
}

impl TableEngine {
    pub(crate) fn apply_hybrid_deltas(
        &self,
        payload_deltas: &[PayloadDelta],
        multivec_deltas: &[MultiVecDelta],
    ) {
        for delta in payload_deltas {
            self.apply_payload_delta(delta);
        }
        for delta in multivec_deltas {
            self.apply_multivec_delta(delta);
        }
    }

    fn apply_payload_delta(&self, delta: &PayloadDelta) {
        let Some(cached) = self
            .vector_registry
            .payload_indexes()
            .load()
            .get(&delta.table_id)
            .cloned()
        else {
            return;
        };
        let mut guard = cached.state.write();
        if guard.version != delta.prev_ver {
            drop(guard);
            self.vector_registry
                .payload_indexes()
                .remove(&delta.table_id);
            return;
        }
        let apply_res = match &delta.op {
            PayloadDeltaOp::Upsert {
                key,
                comp_key,
                attrs,
            } => {
                let refs: Vec<(&str, PayloadValue)> = attrs
                    .iter()
                    .map(|(name, val)| (name.as_str(), val.clone()))
                    .collect();
                guard.index.upsert_doc(delta.doc_id, &refs).map(|()| {
                    guard.doc_to_key.insert(delta.doc_id, key.clone());
                    guard.key_to_doc.insert(comp_key.clone(), delta.doc_id);
                })
            }
            PayloadDeltaOp::Remove { comp_key } => {
                guard.index.remove_doc(delta.doc_id);
                guard.doc_to_key.remove(&delta.doc_id);
                guard.key_to_doc.remove(comp_key);
                Ok(())
            }
        };
        if apply_res.is_err() {
            drop(guard);
            self.vector_registry
                .payload_indexes()
                .remove(&delta.table_id);
            return;
        }
        guard.version = delta.new_ver;
    }

    fn apply_multivec_delta(&self, delta: &MultiVecDelta) {
        let key = (delta.table_id, delta.mv_id);
        let Some(cached) = self
            .vector_registry
            .multivec_indexes()
            .load()
            .get(&key)
            .cloned()
        else {
            return;
        };
        let mut guard = cached.state.write();
        if guard.version != delta.prev_ver {
            drop(guard);
            self.vector_registry.multivec_indexes().remove(&key);
            return;
        }
        let apply_res = match &delta.op {
            MultiVecDeltaOp::Upsert { tokens } => {
                guard.index.upsert_doc_vecs(u64::from(delta.doc_id), tokens)
            }
            MultiVecDeltaOp::Remove => {
                guard.index.remove_doc(u64::from(delta.doc_id));
                Ok(())
            }
        };
        if apply_res.is_err() {
            drop(guard);
            self.vector_registry.multivec_indexes().remove(&key);
            return;
        }
        guard.version = delta.new_ver;
    }
}
