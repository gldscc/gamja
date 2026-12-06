use super::{BranchedObjectService, resolve_non_main_selector, validate_branch_key};
use crate::branch_codec::{
    BranchObjectEntry, ReceiptReadBody, decode_branch_entry, entry_to_object_info,
};
use contracts::{
    branch::BranchSelector,
    shard::{ReadBody, ReadReply, ReadRequest},
};
use model::{DatasetId, Error, ObjectInfo, Result};
use std::{io::Write, sync::Arc};

impl BranchedObjectService {
    pub fn head_object_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectInfo> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.head_object(dataset, key);
        };
        let view = self.open_branch_view(sel)?;
        let okey = validate_branch_key(dataset, key)?;
        if let Some(raw) = view.get(&okey)? {
            let entry = decode_branch_entry(&raw)?;
            return entry_to_object_info(dataset, key, view.as_of_generation(), &entry)?
                .ok_or(Error::NotFound);
        }
        self.inner.head_object(dataset, key)
    }

    pub fn open_read_branch(
        &self,
        dataset: DatasetId,
        key: &str,
        selector: Option<&BranchSelector>,
    ) -> Option<Result<ReadReply>> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.open_read(dataset, key);
        };
        Some((|| {
            let view = self.open_branch_view(sel)?;
            let okey = validate_branch_key(dataset, key)?;
            if let Some(raw) = view.get(&okey)? {
                let entry = decode_branch_entry(&raw)?;
                let object = entry_to_object_info(dataset, key, view.as_of_generation(), &entry)?
                    .ok_or(Error::NotFound)?;
                let body: Box<dyn ReadBody> = match entry {
                    BranchObjectEntry::Deleted => return Err(Error::NotFound),
                    BranchObjectEntry::LiveReceipt { receipt, .. } => Box::new(ReceiptReadBody {
                        blob: Arc::clone(&self.blob),
                        receipt,
                    }),
                };
                return Ok(ReadReply { object, body });
            }
            contracts::shard::open_local(
                &self.inner,
                ReadRequest {
                    dataset,
                    key,
                    expected_version: None,
                },
            )
        })())
    }

    pub fn get_range_branch(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
        selector: Option<&BranchSelector>,
    ) -> Result<()> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.get_range(object, offset, length, output);
        };
        offset
            .checked_add(length)
            .filter(|&e| e <= object.size)
            .ok_or(Error::InvalidArgument("read exceeds object size".into()))?;
        let view = self.open_branch_view(sel)?;
        let okey = validate_branch_key(object.dataset_id, &object.key)?;
        if let Some(raw) = view.get(&okey)? {
            match decode_branch_entry(&raw)? {
                BranchObjectEntry::Deleted => return Err(Error::NotFound),
                BranchObjectEntry::LiveReceipt { receipt, .. } => {
                    return self.blob.read_range(&receipt, offset, length, output);
                }
            }
        }
        self.inner.get_range(object, offset, length, output)
    }
}
