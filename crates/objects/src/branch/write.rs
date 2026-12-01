use super::{BranchedObjectService, resolve_non_main_selector, validate_branch_key};
use crate::branch_codec::{
    BranchObjectEntry, MAX_INLINE_BRANCH_OBJECT_BYTES, encode_deleted_entry, encode_inline_entry,
    encode_receipt_entry_meta, entry_to_object_info,
};
use contracts::branch::{BranchId, BranchSelector};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result};
use std::io::Read;

fn ensure_mutable_branch(sel: &BranchSelector) -> Result<()> {
    if sel.as_of_ms.is_some() {
        return Err(Error::InvalidArgument(
            "cannot mutate historical as_of branch view",
        ));
    }
    let branch_id = sel.branch_id()?.unwrap_or_else(BranchId::main);
    if branch_id.is_main() {
        return Err(Error::InvalidArgument(
            "cannot write branch overlay on reserved 'main' branch",
        ));
    }
    Ok(())
}

impl BranchedObjectService {
    pub fn put_object_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectInfo> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self
                .inner
                .put_object(dataset, key, input, condition, application_metadata);
        };
        ensure_mutable_branch(sel)?;
        model::validate_application_metadata(application_metadata)?;
        let view = self.open_branch_view(sel)?;
        self.check_condition(dataset, key, condition, sel)?;
        let okey = validate_branch_key(dataset, key)?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        let mut exceed_inline = false;
        loop {
            let n = input.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if buf.len() + n > MAX_INLINE_BRANCH_OBJECT_BYTES {
                exceed_inline = true;
                buf.extend_from_slice(&chunk[..n]);
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }

        let modified = Some(model::time::unix_now_secs());
        if !exceed_inline {
            let hash = model::ChunkId::from_bytes(&buf);
            let size = buf.len() as u64;
            let encoded =
                encode_inline_entry(size, modified, Some(hash), application_metadata, &buf)?;
            view.put(&okey, &encoded)?;
            let entry = BranchObjectEntry::LiveInline {
                size,
                modified_secs: modified,
                content_hash: Some(hash),
                application_metadata: application_metadata.to_vec(),
                payload: buf,
            };
            return entry_to_object_info(dataset, key, view.as_of_generation().max(1), &entry)?
                .ok_or(Error::NotFound);
        }

        let (Some(blob), Some(ns)) = (&self.blob, &self.namespace) else {
            return Err(Error::InvalidArgument(
                "large branch object write requires BlobPort",
            ));
        };
        let op = ns.allocate_operation(dataset)?;
        let mut reader = std::io::Cursor::new(buf).chain(input);
        let receipt = blob.prepare(dataset, op, &mut reader)?;
        let meta_hdr = encode_receipt_entry_meta(modified, application_metadata)?;
        view.put_receipt(&okey, &receipt, &meta_hdr)?;
        let entry = BranchObjectEntry::LiveReceipt {
            modified_secs: modified,
            application_metadata: application_metadata.to_vec(),
            receipt,
        };
        entry_to_object_info(dataset, key, view.as_of_generation().max(1), &entry)?
            .ok_or(Error::NotFound)
    }

    pub fn delete_object_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
        selector: Option<&BranchSelector>,
    ) -> Result<()> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.delete_object(dataset, key, condition);
        };
        ensure_mutable_branch(sel)?;
        let view = self.open_branch_view(sel)?;
        self.check_condition(dataset, key, condition, sel)?;
        let okey = validate_branch_key(dataset, key)?;
        view.put(&okey, &encode_deleted_entry())
    }
}
