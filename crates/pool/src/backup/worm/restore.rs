#![forbid(unsafe_code)]

use super::{
    RestoredWormSnapshot, WormLockStore,
    codec::{
        WormObjectEntry, WormSnapshotHeader, assemble_and_verify_payload, decode_worm_object_entry,
        decode_worm_snapshot_header, resolve_entry_extents,
    },
    roots::{encode_receipt, worm_obj_key, worm_rcpt_key, worm_snap_key},
};
use crate::backup::RestoredObject;
use contracts::{ObjectService, security_shield::WormLockRecord};
use model::{
    CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, Result, crypto::ct_eq,
};
use std::io::Cursor;
use volume::Snapshot;

impl WormLockStore {
    fn verify_worm_entries(
        &self,
        lock_id: &str,
    ) -> Result<(
        WormLockRecord,
        Snapshot,
        WormSnapshotHeader,
        Vec<WormObjectEntry>,
    )> {
        let lock = self.get_worm_lock(lock_id)?;
        let snap = self.storage.snapshot()?;
        let header_raw = snap
            .get(&worm_snap_key(lock_id))?
            .ok_or_else(|| Error::Corruption("missing WORM snapshot manifest header".into()))?;
        let header = decode_worm_snapshot_header(&header_raw)?;
        if header.lock_id != lock.lock_id || header.snapshot_id != lock.target.snapshot_id {
            return Err(Error::Corruption(
                "WORM snapshot manifest header mismatch".into(),
            ));
        }

        let mut entries = Vec::with_capacity(header.object_count as usize);
        let mut manifest_hasher = blake3::Hasher::new();
        let mut verified_bytes = 0u64;

        for idx in 0..header.object_count {
            let entry_raw = snap
                .get(&worm_obj_key(lock_id, idx))?
                .ok_or_else(|| Error::Corruption("missing WORM object entry".into()))?;
            manifest_hasher.update(&idx.to_be_bytes());
            manifest_hasher.update(&entry_raw);

            let entry = decode_worm_object_entry(&entry_raw)?;
            if let Some(rcpt) = &entry.receipt {
                let stored = snap.get(&worm_rcpt_key(lock_id, rcpt))?.ok_or_else(|| {
                    Error::Corruption("missing WORM pinned receipt for object".into())
                })?;
                if !ct_eq(&stored, &encode_receipt(rcpt)) {
                    return Err(Error::Corruption(
                        "WORM pinned receipt mismatch for object".into(),
                    ));
                }
            }
            verified_bytes = verified_bytes.saturating_add(entry.total_bytes);
            entries.push(entry);
        }

        if !ct_eq(
            manifest_hasher.finalize().as_bytes(),
            &header.manifest_blake3,
        ) || verified_bytes != header.total_bytes
        {
            return Err(Error::Corruption(
                "WORM snapshot manifest checksum or byte total mismatch".into(),
            ));
        }

        Ok((lock, snap, header, entries))
    }

    /// Verify every manifest, pinned receipt, extent BLAKE3 hash, and object digest under `lock_id`,
    /// failing closed with [`Error::Corruption`] on any tampering or missing data.
    pub fn restore_from_worm_lock(&self, lock_id: &str) -> Result<RestoredWormSnapshot> {
        let (lock, snap, header, entries) = self.verify_worm_entries(lock_id)?;
        let mut restored_objects = Vec::with_capacity(entries.len());
        let mut verified_bytes = 0u64;

        for entry in entries {
            let payload = if entry.total_bytes == 0 {
                if !ct_eq(blake3::hash(b"").as_bytes(), &entry.content_blake3) {
                    return Err(Error::Corruption(
                        format!(
                            "WORM restored object '{}' content BLAKE3 mismatch",
                            entry.key
                        )
                        .into(),
                    ));
                }
                Vec::new()
            } else {
                let slab = self.slab.as_deref().ok_or_else(|| {
                    Error::InvalidArgument("WORM payload assembly requires SlabPort".into())
                })?;
                let extents = resolve_entry_extents(&snap, &entry)?;
                assemble_and_verify_payload(slab, &entry, &extents)?
            };
            verified_bytes = verified_bytes.saturating_add(entry.total_bytes);
            restored_objects.push(RestoredObject {
                dataset_id: entry.dataset_id,
                key: entry.key,
                generation: entry.generation,
                payload,
                application_metadata: entry.application_metadata,
            });
        }

        Ok(RestoredWormSnapshot {
            lock,
            verified_objects: restored_objects.len(),
            verified_bytes,
            manifest_blake3_hex: header.manifest_blake3_hex(),
            objects: restored_objects,
        })
    }

    /// Verify manifest checksums and restore all pre-infection objects losslessly via `O(1)`
    /// `ObjectCloning` (preserving full `application_metadata` with zero payload reads).
    pub fn restore_into_object_service(
        &self,
        lock_id: &str,
        object_service: &dyn ObjectService,
    ) -> Result<RestoredWormSnapshot> {
        let (lock, snap, header, entries) = self.verify_worm_entries(lock_id)?;
        let cloner = object_service.cloning();
        let mut restored_objects = Vec::with_capacity(entries.len());
        let mut verified_bytes = 0u64;

        for entry in entries {
            if let (Some(receipt), Some(cloner)) = (&entry.receipt, cloner) {
                let source = ObjectInfo::from_blob(
                    CommittedObject {
                        dataset_id: DatasetId(entry.dataset_id),
                        key: entry.key.clone(),
                        generation: entry.generation,
                        receipt: receipt.clone(),
                    },
                    entry.application_metadata.clone(),
                )?;
                cloner.compose_objects(
                    cloner.domain_id(),
                    &[source],
                    &entry.key,
                    ObjectCondition::Any,
                    &entry.application_metadata,
                )?;
            } else if entry.total_bytes == 0 {
                object_service.put_object(
                    DatasetId(entry.dataset_id),
                    &entry.key,
                    &mut Cursor::new(&[]),
                    ObjectCondition::Any,
                    &entry.application_metadata,
                )?;
            } else {
                let slab = self.slab.as_deref().ok_or_else(|| {
                    Error::InvalidArgument("WORM payload restore requires SlabPort".into())
                })?;
                let extents = resolve_entry_extents(&snap, &entry)?;
                let payload = assemble_and_verify_payload(slab, &entry, &extents)?;
                let mut cursor = Cursor::new(payload.as_slice());
                object_service.put_object(
                    DatasetId(entry.dataset_id),
                    &entry.key,
                    &mut cursor,
                    ObjectCondition::Any,
                    &entry.application_metadata,
                )?;
            }
            verified_bytes = verified_bytes.saturating_add(entry.total_bytes);
            restored_objects.push(RestoredObject {
                dataset_id: entry.dataset_id,
                key: entry.key,
                generation: entry.generation,
                payload: Vec::new(),
                application_metadata: entry.application_metadata,
            });
        }

        Ok(RestoredWormSnapshot {
            lock,
            verified_objects: restored_objects.len(),
            verified_bytes,
            manifest_blake3_hex: header.manifest_blake3_hex(),
            objects: restored_objects,
        })
    }
}
