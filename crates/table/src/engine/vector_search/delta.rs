use crate::{
    engine::{
        codec::decode_vec_delta_into, hybrid_cache::resolve_doc_id_from_snap,
        store_io::scan_snapshot_prefix,
    },
    keys,
};
use contracts::table::{KeyScalar, TableId, TableKey};
use model::Result;
use std::{
    cmp::Ordering,
    collections::{BinaryHeap, HashSet},
};
use vector::{DistanceMetric, DocBitset};
use volume::Snapshot;

#[derive(Clone)]
struct DeltaCandidate {
    score: f32,
    key: TableKey,
}

impl PartialEq for DeltaCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for DeltaCandidate {}

impl Ord for DeltaCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .total_cmp(&other.score)
            .then_with(|| cmp_table_key(&self.key, &other.key))
    }
}

impl PartialOrd for DeltaCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub(super) fn cmp_table_key(a: &TableKey, b: &TableKey) -> Ordering {
    let pk_ord = a.pk.cmp_canonical(&b.pk).unwrap_or(Ordering::Equal);
    if pk_ord != Ordering::Equal {
        return pk_ord;
    }
    match (&a.sk, &b.sk) {
        (Some(sa), Some(sb)) => sa.cmp_canonical(sb).unwrap_or(Ordering::Equal),
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn scan_hot_vec_delta(
    snap: &Snapshot,
    table_id: TableId,
    vidx_id: u32,
    dim: usize,
    metric: DistanceMetric,
    query: &[f32],
    cap: usize,
    target_pk: Option<&KeyScalar>,
    bitset: Option<&DocBitset>,
    shadowed: &mut HashSet<TableKey>,
    candidates: &mut Vec<(f32, TableKey)>,
) -> Result<()> {
    let prefix = match target_pk {
        Some(pk) => keys::vec_delta_pk_prefix(table_id, vidx_id, pk)?,
        None => keys::vec_delta_index_prefix(table_id, vidx_id)?,
    };
    let cap = cap.max(1);
    let mut heap: BinaryHeap<DeltaCandidate> = BinaryHeap::with_capacity(cap.min(256));
    let mut vec_buf = Vec::with_capacity(dim);

    scan_snapshot_prefix(snap, &prefix, None, true, |k, v| {
        let key = keys::decode_vec_delta_key(table_id, vidx_id, k)?;
        if decode_vec_delta_into(v, dim, &mut vec_buf)? {
            if let Some(bs) = bitset
                && !resolve_doc_id_from_snap(snap, table_id, &key)?
                    .is_some_and(|id| bs.contains(id))
            {
                shadowed.insert(key);
                return Ok(true);
            }
            let score = metric.distance(query, &vec_buf);
            if heap.len() < cap {
                shadowed.insert(key.clone());
                heap.push(DeltaCandidate { score, key });
            } else if let Some(worst) = heap.peek()
                && score
                    .total_cmp(&worst.score)
                    .then_with(|| cmp_table_key(&key, &worst.key))
                    == Ordering::Less
            {
                shadowed.insert(key.clone());
                heap.pop();
                heap.push(DeltaCandidate { score, key });
            } else {
                shadowed.insert(key);
            }
        } else {
            shadowed.insert(key);
        }
        Ok(true)
    })?;

    candidates.extend(heap.into_iter().map(|c| (c.score, c.key)));
    Ok(())
}
