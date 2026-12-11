//! Activate the SPFresh directory format before hydrating an RDB index.

use super::{
    VectorIndexKey, VectorIndexRegistry,
    persist::{
        commit_owned_ops, directory_format_key, encode_manifest, manifest_key, read_manifest_at,
    },
};
use contracts::{
    rdb::{RdbError, RdbResult},
    slab::{ScopedSlabWrite, SlabPort},
};
use model::Error;
use vector::spfresh::{
    NlistTarget,
    codec::{DIRECTORY_FORMAT_STAMP, migration::upgrade_directory},
};
use volume::{KvOp, Store};

pub(super) fn activate_directory(
    registry: &VectorIndexRegistry,
    key: VectorIndexKey,
    store: &Store,
    slab: &dyn SlabPort,
) -> RdbResult<()> {
    let stamp_key = directory_format_key(key);
    let snap = store.snapshot().map_err(RdbError::from_model_error)?;
    if let Some(valid) = snap
        .get_with(&stamp_key, |raw| Ok(raw == DIRECTORY_FORMAT_STAMP))
        .map_err(RdbError::from_model_error)?
    {
        return if valid {
            Ok(())
        } else {
            Err(RdbError::from_model_error(Error::corruption(
                "unsupported RDB vector directory format stamp",
            )))
        };
    }
    let Some(mut manifest) = read_manifest_at(&snap, key)? else {
        return Ok(());
    };
    drop(snap);
    let durability = registry.durability_for(store)?;
    durability
        .before_write(0)
        .map_err(RdbError::from_model_error)?;
    let old_ptr = manifest.dir_extent_ptr.ok_or_else(|| {
        RdbError::from_model_error(Error::corruption("missing RDB vector directory extent"))
    })?;
    let bytes = slab.get(&old_ptr).map_err(RdbError::from_model_error)?;
    if let Some(converted) =
        upgrade_directory(&bytes, NlistTarget::Unconfigured).map_err(RdbError::from_model_error)?
    {
        let (ptr, staged) =
            ScopedSlabWrite::put_staged(slab, &converted).map_err(RdbError::from_model_error)?;
        manifest.dir_extent_ptr = Some(ptr);
        let result = crate::storage::commit_rdb_kv_ops_durable(
            store,
            durability.as_ref(),
            0,
            &[KvOp::Put(&manifest_key(key), &encode_manifest(&manifest)?)],
        );
        if result.is_ok() || matches!(result, Err(Error::OutcomeUnknown(_))) {
            // Recovery can publish the staged pointer after an uncertain commit.
            let _ = staged.disarm_after_kv_commit();
        }
        result.map_err(RdbError::from_model_error)?;
        if ptr != old_ptr {
            let _ = slab.release(&old_ptr);
        }
    }
    commit_owned_ops(
        store,
        durability.as_ref(),
        &[(stamp_key, Some(DIRECTORY_FORMAT_STAMP.to_vec()))],
    )
}
