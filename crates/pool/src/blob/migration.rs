//! Validate legacy records before changing the schema of an independently copied image.
use super::{NativeBlob, READ_BYTES, format, gc, keys, read};
use model::{Error, Result};
use std::sync::Arc;
use volume::{Snapshot, Store};

impl NativeBlob {
    /// Explicit migration only. Normal open/initialize never upgrades a v1 image.
    pub fn migrate_manifest_schema(store: Arc<Store>) -> Result<()> {
        let snapshot = store.snapshot()?;
        if snapshot.get(&keys::schema())?.as_deref() != Some(format::LEGACY_SCHEMA) {
            return Err(Error::InvalidArgument("migration requires native Blob v1"));
        }
        let _memory = store.reserve_memory(READ_BYTES)?;
        let mut rows = snapshot.try_clone()?.export(Some(keys::PREFIX))?;
        while let Some(row) = rows.next_row()? {
            if !row.key().starts_with(keys::PREFIX) {
                break;
            }
            let kind = row.key().get(keys::PREFIX.len()).copied();
            match kind {
                Some(keys::STAGE) => {
                    let (dataset, operation) = gc::decode_stage(row.key())?;
                    let stage = format::Stage::decode(row.value())?;
                    if stage.shared.is_some() {
                        return Err(format::corrupt("legacy stage has a shared Manifest"));
                    }
                    if let Some(retired) = gc::retired(&snapshot, dataset, operation)? {
                        if stage.receipt(dataset, operation)? != retired {
                            return Err(format::corrupt("legacy retired receipt differs"));
                        }
                    } else if stage.kind != format::StageKind::Aborted {
                        validate_manifest(&snapshot, dataset, operation, &stage)?;
                    }
                }
                Some(keys::LOCATOR) => {
                    let (dataset, handle) = gc::decode_locator(row.key())?;
                    let locator = format::Locator::decode(dataset, handle, row.value())?;
                    read::chunk(&snapshot, locator)?;
                }
                Some(keys::INDEX) => {
                    let (dataset, hash) = gc::decode_index_key(row.key())?;
                    let handle = format::handle(row.value())?;
                    if read::locator(&snapshot, dataset, handle)?.hash != hash {
                        return Err(format::corrupt("legacy hash index differs from Locator"));
                    }
                }
                Some(keys::MANIFEST) => {
                    let (dataset, operation, offset) = gc::decode_manifest_key(row.key())?;
                    let raw = snapshot
                        .get(&keys::stage(dataset, operation))?
                        .ok_or_else(|| format::corrupt("legacy Manifest has no Stage"))?;
                    let stage = format::Stage::decode(&raw)?;
                    let block = format::Block::decode(row.value())?;
                    if offset
                        .checked_add(block.bytes())
                        .is_none_or(|end| end > stage.logical)
                    {
                        return Err(format::corrupt("legacy Manifest exceeds Stage"));
                    }
                }
                Some(b'v')
                    if row.key() == keys::schema() && row.value() == format::LEGACY_SCHEMA => {}
                Some(b'o') if row.key() == keys::operation_counter() && row.value().len() == 16 => {
                }
                Some(b'h')
                    if row.key().len() == keys::kind_prefix(b'h').len() + 8
                        && row.value().len() == 8 => {}
                _ => return Err(format::corrupt("unsupported legacy native record")),
            }
        }
        drop(rows);
        drop(snapshot);
        store.transaction_wait(super::WRITER_WAIT, |tx| {
            if tx.get(&keys::schema())?.as_deref() != Some(format::LEGACY_SCHEMA) {
                return Err(Error::Conflict(
                    "legacy schema changed during migration".into(),
                ));
            }
            tx.put(&keys::schema(), format::SCHEMA)
        })
    }
}

fn validate_manifest(
    snapshot: &Snapshot,
    dataset: model::DatasetId,
    operation: model::OperationId,
    stage: &format::Stage,
) -> Result<()> {
    let prefix = keys::manifest_prefix(dataset, operation);
    let mut rows = snapshot.try_clone()?.export(Some(&prefix))?;
    let (mut position, mut count) = (0u64, 0u64);
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(&prefix) {
            break;
        }
        if keys::offset(row.key(), &prefix)? != position {
            return Err(format::corrupt("legacy Manifest gap or overlap"));
        }
        let block = format::Block::decode(row.value())?;
        for item in &block.entries[..block.count] {
            let locator = read::locator(snapshot, dataset, item.handle)?;
            if locator.logical_bytes != item.length
                || snapshot
                    .get(&keys::index(dataset, locator.hash))?
                    .map(|v| format::handle(&v))
                    .transpose()?
                    != Some(item.handle)
            {
                return Err(format::corrupt("legacy Manifest/Locator/index differ"));
            }
            position = position
                .checked_add(u64::from(item.length))
                .ok_or_else(|| format::corrupt("legacy Manifest length overflow"))?;
            count += 1;
        }
    }
    if position != stage.logical || count != stage.chunks {
        return Err(format::corrupt("legacy Manifest terminal differs"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::ObjectService;
    use model::{DatasetId, ObjectCondition};
    use std::{
        fs::File,
        io::{Cursor, Read},
        path::Path,
        time::Duration,
    };

    fn hash(path: &Path) -> blake3::Hash {
        let mut file = File::open(path).unwrap();
        let mut buffer = [0; 65536];
        let mut hasher = blake3::Hasher::new();
        loop {
            let n = file.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        hasher.finalize()
    }

    #[test]
    fn legacy_copy_preserves_source_data_and_rejects_active_or_existing_destinations() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("legacy.img");
        let target = dir.path().join("shared.img");
        let limits = volume::Limits::default();
        let pool = crate::Pool::create_image(&source, 32 << 20, limits.clone()).unwrap();
        let body = (0..524288).map(|n| (n % 251) as u8).collect::<Vec<_>>();
        let objects = pool.objects();
        objects
            .put_object(
                DatasetId(1),
                "retained",
                &mut Cursor::new(&body),
                ObjectCondition::Missing,
                b"metadata",
            )
            .unwrap();
        assert!(crate::migration::manifest_image(&source, &target, limits.clone()).is_err());
        assert!(!target.exists());
        drop(objects);
        // This fixture has only v1 direct records; relabel it to the exact old schema.
        pool.raw_store()
            .transaction(|tx| tx.put(&keys::schema(), format::LEGACY_SCHEMA))
            .unwrap();
        pool.drain(Duration::from_secs(5)).unwrap();
        drop(pool);
        assert!(crate::Pool::open(std::slice::from_ref(&source), limits.clone()).is_err());
        // The copied target can repair a missing witness. Inspecting the source must not.
        {
            use std::os::unix::fs::FileExt;
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&source)
                .unwrap();
            file.write_all_at(&[0; volume::PAGE_BYTES], volume::format::WITNESS_OFFSETS[0])
                .unwrap();
            file.sync_all().unwrap();
        }
        let before = hash(&source);
        assert!(volume::device::Group::open_without_repair(std::slice::from_ref(&source)).is_err());
        crate::migration::manifest_image(&source, &target, limits.clone()).unwrap();
        assert_eq!(hash(&source), before);
        let migrated = crate::Pool::open(std::slice::from_ref(&target), limits.clone()).unwrap();
        let objects = migrated.objects();
        let object = objects.head_object(DatasetId(1), "retained").unwrap();
        assert_eq!(object.application_metadata, b"metadata");
        let mut actual = Vec::new();
        objects
            .get_range(&object, 0, object.size, &mut actual)
            .unwrap();
        assert_eq!(actual, body);
        let target_before = hash(&target);
        assert!(crate::migration::manifest_image(&source, &target, limits.clone()).is_err());
        assert_eq!(hash(&target), target_before);
        drop(objects);
        migrated.drain(Duration::from_secs(5)).unwrap();
        drop(migrated);
        let next = dir.path().join("not-legacy.img");
        assert!(crate::migration::manifest_image(&target, &next, limits).is_err());
        assert_eq!(hash(&source), before);
    }
}
