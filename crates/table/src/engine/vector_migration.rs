//! Owner activation of the SPFresh directory format on a table shard.

use super::{
    TableEngine, WriteContext, WriteOpKind,
    codec::{VecIndexManifest, decode_raw_or_slab},
    store_io::write_centroid_directory_bytes_tx,
};
use crate::keys;
use contracts::table::{TableId, decode_table_schema};
use model::{Error, Result};
use vector::spfresh::{
    NlistTarget,
    codec::{DIRECTORY_FORMAT_STAMP, migration::upgrade_directory},
};

impl TableEngine {
    /// Rewrite legacy directories before this shard owner serves its table indexes.
    /// Each directory and its byte accounting commit before the format stamp.
    pub fn activate_vector_directory_format(&self) -> Result<()> {
        let _maint = self.vector_maint_lock.lock();
        for schema in self.list_tables()? {
            for spec in &schema.vector_indexes {
                self.activate_vector_directory(
                    schema.id,
                    keys::deterministic_index_id(&spec.name),
                )?;
            }
        }
        Ok(())
    }

    fn activate_vector_directory(&self, table_id: TableId, index_id: u32) -> Result<()> {
        let key = keys::spfresh_dir_key(table_id, index_id)?;
        let stamp_key = keys::spfresh_dir_format_key(table_id, index_id)?;
        let snap = self.store.snapshot()?;
        if snap.get_with(&stamp_key, valid_stamp)?.unwrap_or(false)
            || snap.get_with(&key, |_| Ok(()))?.is_none()
        {
            return Ok(());
        }
        drop(snap);

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorDirectoryMigration,
        };
        self.bridge.before_write(&ctx)?;
        let needs_stamp = self.execute_write_tx(table_id, &ctx, |tx| {
            let Some(raw) = tx.get(&key)? else {
                return Ok(false);
            };
            let schema_raw = tx
                .get(&keys::meta_key(table_id, b"schema")?)?
                .ok_or_else(|| Error::corruption("SPFresh directory has no stored table schema"))?;
            let schema = decode_table_schema(&schema_raw)?;
            let spec = schema
                .vector_indexes
                .iter()
                .find(|spec| keys::deterministic_index_id(&spec.name) == index_id)
                .ok_or_else(|| Error::corruption("SPFresh directory has no stored index spec"))?;
            let bytes = decode_raw_or_slab(tx.slab_port(), &raw)?;
            let target = NlistTarget::Configured(spec.nlist);
            if let Some(converted) = upgrade_directory(&bytes, target)? {
                let (old_bytes, new_bytes) =
                    write_centroid_directory_bytes_tx(tx, key.clone(), converted)?;
                let manifest_key = VecIndexManifest::meta_key(table_id, index_id)?;
                if let Some(raw) = tx.get(&manifest_key)? {
                    let mut manifest = VecIndexManifest::decode(&raw)?;
                    manifest.total_bytes = manifest
                        .total_bytes
                        .saturating_sub(old_bytes)
                        .saturating_add(new_bytes);
                    tx.put(&manifest_key, &manifest.encode())?;
                }
            }
            Ok(true)
        })?;
        if needs_stamp {
            self.execute_write_tx(table_id, &ctx, |tx| {
                if tx.get(&key)?.is_some() {
                    tx.put(&stamp_key, &DIRECTORY_FORMAT_STAMP)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

fn valid_stamp(bytes: &[u8]) -> Result<bool> {
    if bytes != DIRECTORY_FORMAT_STAMP {
        return Err(Error::corruption(
            "unsupported SPFresh directory format stamp",
        ));
    }
    Ok(true)
}
