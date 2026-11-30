use super::IndexTarget;
use crate::{
    engine::{
        TableEngine,
        codec::{SpfreshMapEntry, VecIndexManifest, decode_vec_delta, pk_hash_u64},
        store_io::{self, scan_snapshot_prefix},
        vector_tiering::{
            ColdVectorManifest, ColdVectorTierPort, load_cold_manifest_snap,
            load_full_cold_posting_list,
        },
    },
    keys,
};
use contracts::table::{TableId, TableKey};
use model::{Error, Result};
use vector::spfresh::{
    CentroidDirectory, LireOutcome, PostingList, PostingListId, PostingStorage, SpfreshConfig,
    VectorDelete, VectorRecordId, VectorUpsert, apply_mutations,
};
use volume::Snapshot;

struct SnapshotPostingStorage<'a> {
    snap: &'a Snapshot,
    table_id: TableId,
    vidx_id: u32,
    cold_manifest: Option<&'a ColdVectorManifest>,
    cold_tier: Option<&'a dyn ColdVectorTierPort>,
}

impl PostingStorage for SnapshotPostingStorage<'_> {
    fn load_list(&mut self, list_id: PostingListId) -> Result<PostingList> {
        match store_io::load_posting_list(self.snap, self.table_id, self.vidx_id, list_id) {
            Ok(list) => Ok(list),
            Err(Error::NotFound) => {
                if let (Some(manifest), Some(tier)) = (self.cold_manifest, self.cold_tier)
                    && manifest.lists.contains_key(&list_id)
                {
                    return load_full_cold_posting_list(tier, manifest, list_id);
                }
                Err(Error::NotFound)
            }
            Err(err) => Err(err),
        }
    }
}

pub(super) struct PendingUpsert {
    pub(super) record_id: VectorRecordId,
    pub(super) version: u64,
    pub(super) pk_hash: u64,
    pub(super) old_list_id: Option<PostingListId>,
    pub(super) vector: Vec<f32>,
    pub(super) key: TableKey,
    pub(super) comp_key: Vec<u8>,
    pub(super) is_new: bool,
}

pub(super) struct CollectedDeltaBatch {
    pub(super) pending_upserts: Vec<PendingUpsert>,
    pub(super) deletes: Vec<VectorDelete>,
    pub(super) deleted_records: Vec<(VectorRecordId, Vec<u8>)>,
    pub(super) delta_keys_to_clear: Vec<(Vec<u8>, Vec<u8>)>,
    pub(super) next_record_id: u64,
    pub(super) next_record_version: u64,
}

pub(super) fn load_index_state(
    snap: &Snapshot,
    target: &IndexTarget,
    config: SpfreshConfig,
) -> Result<(VecIndexManifest, CentroidDirectory, Vec<u8>)> {
    let manifest_key = VecIndexManifest::meta_key(target.table_id, target.vidx_id)?;
    let old_manifest = match snap.get(&manifest_key)? {
        Some(raw) => VecIndexManifest::decode(&raw)?,
        None => VecIndexManifest::default(),
    };
    let dir = match store_io::load_centroid_directory(snap, target.table_id, target.vidx_id)? {
        Some(d) => d,
        None => CentroidDirectory::new(config)?,
    };
    Ok((old_manifest, dir, manifest_key))
}

pub(super) fn collect_delta_batch(
    snap: &Snapshot,
    target: &IndexTarget,
    old_manifest: &VecIndexManifest,
) -> Result<CollectedDeltaBatch> {
    let mut batch = CollectedDeltaBatch {
        pending_upserts: Vec::new(),
        deletes: Vec::new(),
        deleted_records: Vec::new(),
        delta_keys_to_clear: Vec::new(),
        next_record_id: old_manifest.next_record_id,
        next_record_version: old_manifest.next_record_version,
    };

    let delta_prefix = keys::vec_delta_index_prefix(target.table_id, target.vidx_id)?;
    scan_snapshot_prefix(snap, &delta_prefix, None, true, |k, v| {
        let key = keys::decode_vec_delta_key(target.table_id, target.vidx_id, k)?;
        let comp_key = key.encode_composite_key()?;
        let map_key = keys::spfresh_map_key(target.table_id, target.vidx_id, &comp_key)?;
        let existing = snap
            .get(&map_key)?
            .map(|raw| SpfreshMapEntry::decode(&raw))
            .transpose()?;
        match decode_vec_delta(v, target.dim)? {
            Some(vector) => {
                let (record_id, old_list_id, is_new) = match existing {
                    Some(entry) => (entry.record_id, Some(entry.list_id), false),
                    None => {
                        let id = batch.next_record_id;
                        batch.next_record_id =
                            batch.next_record_id.checked_add(1).ok_or_else(|| {
                                Error::ResourceExhausted("SPFresh record id overflow".into())
                            })?;
                        (id, None, true)
                    }
                };
                let version = batch.next_record_version;
                batch.next_record_version =
                    batch.next_record_version.checked_add(1).ok_or_else(|| {
                        Error::ResourceExhausted("SPFresh record version overflow".into())
                    })?;
                let pk_hash = pk_hash_u64(&key.pk)?;
                batch.pending_upserts.push(PendingUpsert {
                    record_id,
                    version,
                    pk_hash,
                    old_list_id,
                    vector,
                    key,
                    comp_key,
                    is_new,
                });
            }
            None => {
                if let Some(entry) = existing {
                    batch.deletes.push(VectorDelete {
                        id: entry.record_id,
                        list_id: entry.list_id,
                    });
                    batch.deleted_records.push((entry.record_id, comp_key));
                }
            }
        }
        batch.delta_keys_to_clear.push((k.to_vec(), v.to_vec()));
        Ok(true)
    })?;

    Ok(batch)
}

pub(super) fn apply_delta_mutations(
    engine: &TableEngine,
    snap: &Snapshot,
    target: &IndexTarget,
    dir: &CentroidDirectory,
    batch: &CollectedDeltaBatch,
) -> Result<(LireOutcome, Option<ColdVectorManifest>)> {
    let upsert_refs: Vec<VectorUpsert<'_>> = batch
        .pending_upserts
        .iter()
        .map(|u| VectorUpsert {
            id: u.record_id,
            version: u.version,
            pk_hash: u.pk_hash,
            old_list_id: u.old_list_id,
            vector: &u.vector,
        })
        .collect();

    let cold_manifest = load_cold_manifest_snap(snap, target.table_id, target.vidx_id)?;
    let mut storage = SnapshotPostingStorage {
        snap,
        table_id: target.table_id,
        vidx_id: target.vidx_id,
        cold_manifest: cold_manifest.as_ref(),
        cold_tier: engine.cold_tier().map(|t| t.as_ref()),
    };
    let outcome = apply_mutations(dir, &mut storage, &upsert_refs, &batch.deletes)?;
    let updated_cold_manifest = prune_cold_manifest(cold_manifest, &outcome);
    Ok((outcome, updated_cold_manifest))
}

fn prune_cold_manifest(
    cold_manifest: Option<ColdVectorManifest>,
    outcome: &LireOutcome,
) -> Option<ColdVectorManifest> {
    cold_manifest.and_then(|mut m| {
        let mut changed = false;
        for list in &outcome.updated_lists {
            if m.lists.remove(&list.list_id).is_some() {
                changed = true;
            }
        }
        for id in &outcome.deleted_list_ids {
            if m.lists.remove(id).is_some() {
                changed = true;
            }
        }
        changed.then_some(m)
    })
}
