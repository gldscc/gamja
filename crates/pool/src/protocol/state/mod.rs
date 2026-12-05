use super::SYSTEM_DATASET;
use contracts::{ObjectService, StateCondition, StateMutation, StatePage, StateStore, state::*};
use model::*;
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fence for protocol state serialization.
use std::{
    io::Cursor,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};
use volume::Store;
mod cleanup;
#[cfg(test)]
mod tests;
mod value;

pub struct Records {
    store: Arc<Store>,
    backing: Arc<dyn ObjectService>,
    prefix: Vec<u8>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence for protocol state serialization.
    serialization: Mutex<()>,
    has_pending_cleanup: AtomicBool,
}
impl Records {
    pub fn new(store: Arc<Store>, backing: Arc<dyn ObjectService>, scope: &str) -> Result<Self> {
        if scope.is_empty()
            || scope.len() > 64
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::InvalidArgument("invalid protocol scope".into()));
        }
        let mut prefix = b"\x81pool/protocol/v1/".to_vec();
        prefix.push(model::binary::checked_u8_len(
            scope.len(),
            "protocol_scope",
        )?);
        prefix.extend(scope.as_bytes());
        prefix.push(0);
        let records = Self {
            store,
            backing,
            prefix,
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for protocol state serialization.
            serialization: Mutex::new(()),
            has_pending_cleanup: AtomicBool::new(true),
        };
        records.clean_pending()?;
        Ok(records)
    }
    fn lock(&self) -> Result<MutexGuard<'_, ()>> {
        self.serialization
            .lock()
            .map_err(|_| Error::ResourceExhausted("protocol state lock is poisoned".into()))
    }
    fn key(&self, key: &str, empty: bool) -> Result<Vec<u8>> {
        if (!empty && key.is_empty())
            || key.len() > MAX_STATE_KEY_BYTES
            || self.prefix.len() + key.len() > volume::tree::MAX_KEY_BYTES
        {
            return Err(Error::InvalidArgument("invalid protocol record key".into()));
        }
        let mut encoded = self.prefix.clone();
        encoded.extend(key.as_bytes());
        Ok(encoded)
    }
    fn inline(bytes: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(42 + bytes.len());
        b.extend([1, 0]);
        b.extend(ChunkId::from_bytes(bytes).0);
        b.extend((bytes.len() as u64).to_be_bytes());
        b.extend(bytes);
        b
    }
    fn revision(bytes: &[u8]) -> Result<ChunkId> {
        if bytes.len() < 42 || bytes[0] != 1 || bytes[1] > 1 {
            return Err(Error::Corruption("invalid protocol record envelope".into()));
        }
        let length = read_u64(&bytes[34..42])?;
        if length > MAX_STATE_BYTES as u64 {
            return Err(Error::Corruption("oversized protocol record".into()));
        }
        Ok(ChunkId(read_array(&bytes[2..34])?))
    }
    /// A large state pointer is itself authoritative, independently of its private object head.
    pub(crate) fn root_receipt(row: &[u8]) -> Result<Option<PreparedReceipt>> {
        let hash = Self::revision(row)?;
        let length = read_u64(&row[34..42])?;
        if row[1] == 0 {
            if row.len() != 42 + length as usize {
                return Err(Error::Corruption("invalid inline protocol length".into()));
            }
            return Ok(None);
        }
        if row.len() < 116 {
            return Err(Error::Corruption("truncated protocol reference".into()));
        }
        let receipt = PreparedReceipt {
            dataset_id: DatasetId(read_u64(&row[42..50])?),
            operation_id: OperationId(read_u128(&row[50..66])?),
            content_hash: ChunkId(read_array(&row[66..98])?),
            logical_bytes: read_u64(&row[98..106])?,
        };
        let generation = read_u64(&row[106..114])?;
        let key_len = read_u16(&row[114..116])? as usize;
        if row.len() != 116 + key_len
            || key_len == 0
            || key_len > 512
            || generation == 0
            || receipt.dataset_id != SYSTEM_DATASET
            || receipt.logical_bytes != length
            || receipt.content_hash != hash
            || std::str::from_utf8(&row[116..]).is_err()
        {
            return Err(Error::Corruption("invalid protocol reference".into()));
        }
        Ok(Some(receipt))
    }
    fn large_object_info(row: &[u8], receipt: PreparedReceipt) -> Result<ObjectInfo> {
        let generation = read_u64(&row[106..114])?;
        let key = std::str::from_utf8(&row[116..])
            .map_err(|_| Error::Corruption("invalid protocol backing key".into()))?
            .to_owned();
        ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: SYSTEM_DATASET,
                key,
                generation,
                receipt,
            },
            Vec::new(),
        )
    }
    fn fetch_large_body(
        &self,
        hash: ChunkId,
        length: usize,
        object: &ObjectInfo,
    ) -> Result<contracts::StateValue> {
        let mut record = value::OwnedRecord::allocate(&self.store, length)?;
        let mut output = record.writer(length);
        let result = self.backing.get_range(object, 0, object.size, &mut output);
        if output.overflowed() {
            return Err(Error::Corruption(
                "protocol record exceeds declared length".into(),
            ));
        }
        result?;
        if record.as_ref().len() != length || ChunkId::from_bytes(record.as_ref()) != hash {
            return Err(Error::Corruption(
                "protocol record integrity mismatch".into(),
            ));
        }
        record.finish()
    }
    fn decode_row(snapshot: &volume::Snapshot, row: &[u8]) -> Result<DecodedRow> {
        let hash = Self::revision(row)?;
        let length = read_u64(&row[34..42])? as usize;
        let Some(receipt) = Self::root_receipt(row)? else {
            if ChunkId::from_bytes(&row[42..]) != hash {
                return Err(Error::Corruption(
                    "protocol record integrity mismatch".into(),
                ));
            }
            let value = if length == 0 {
                contracts::StateValue::new()
            } else {
                contracts::StateValue::from_owner(snapshot.retain_bytes(&row[42..])?)
            };
            return Ok(DecodedRow::Inline(value));
        };
        let object = Self::large_object_info(row, receipt)?;
        Ok(DecodedRow::Large {
            hash,
            length,
            object: Box::new(object),
        })
    }
    fn probe_inline(snapshot: &volume::Snapshot, row: &[u8]) -> Result<FirstProbe> {
        let hash = Self::revision(row)?;
        let length = read_u64(&row[34..42])?;
        if row[1] == 0 && length <= MAX_ATOMIC_STATE_BYTES as u64 {
            if Self::root_receipt(row)?.is_some() {
                return Err(Error::Corruption(
                    "invalid inline protocol reference".into(),
                ));
            }
            if ChunkId::from_bytes(&row[42..]) != hash {
                return Err(Error::Corruption(
                    "protocol record integrity mismatch".into(),
                ));
            }
            let value = if length == 0 {
                contracts::StateValue::new()
            } else {
                contracts::StateValue::from_owner(snapshot.retain_bytes(&row[42..])?)
            };
            return Ok(FirstProbe::Inline(value));
        }
        Ok(FirstProbe::NeedsSerializedReload)
    }
    fn load_row(&self, row: volume::Value) -> Result<contracts::StateValue> {
        let hash = Self::revision(&row)?;
        let length = read_u64(&row[34..42])? as usize;
        let Some(receipt) = Self::root_receipt(&row)? else {
            if ChunkId::from_bytes(&row[42..]) != hash {
                return Err(Error::Corruption(
                    "protocol record integrity mismatch".into(),
                ));
            }
            if length == 0 {
                return Ok(contracts::StateValue::new());
            }
            return Ok(contracts::StateValue::from_owner(value::InlineOwner(row)));
        };
        let object = Self::large_object_info(&row, receipt)?;
        self.fetch_large_body(hash, length, &object)
    }
    fn prepare_mutations(&self, changes: &[StateMutation]) -> Result<Vec<PreparedMutation>> {
        if changes.is_empty() || changes.len() > MAX_STATE_MUTATIONS {
            return Err(Error::InvalidArgument(
                "invalid state mutation batch".into(),
            ));
        }
        let mut prepared = Vec::with_capacity(changes.len());
        let mut size = 0usize;
        for change in changes {
            let key = self.key(&change.key, false)?;
            if prepared
                .iter()
                .any(|(old, _, _): &PreparedMutation| old == &key)
            {
                return Err(Error::InvalidArgument(
                    "duplicate state mutation key".into(),
                ));
            }
            let value = change
                .value
                .as_ref()
                .map(|v| {
                    if v.len() > MAX_ATOMIC_STATE_BYTES {
                        return Err(Error::InvalidArgument(
                            "atomic state value exceeds 60 KiB".into(),
                        ));
                    }
                    size = size
                        .checked_add(v.len())
                        .ok_or(Error::InvalidArgument("state batch overflow".into()))?;
                    Ok(Self::inline(v))
                })
                .transpose()?;
            prepared.push((key, change.condition, value));
        }
        if size > 2 * 1024 * 1024 {
            return Err(Error::InvalidArgument(
                "atomic state batch exceeds 2 MiB".into(),
            ));
        }
        Ok(prepared)
    }
    pub(super) fn apply_locked(&self, changes: &[StateMutation]) -> Result<()> {
        self.clean_pending()?;
        let prepared = self.prepare_mutations(changes)?;
        let retired_cleanup = {
            let snapshot = self.store.snapshot()?;
            let mut retired = Vec::new();
            for (key, condition, _) in &prepared {
                let maybe_body = snapshot.get_with(key, |current| match condition {
                    StateCondition::Any => Ok(Self::body_key(current)?.map(str::to_owned)),
                    StateCondition::Missing => {
                        Err(Error::Conflict("protocol record already exists".into()))
                    }
                    StateCondition::Revision(expected) => {
                        if Self::revision(current)? != *expected {
                            return Err(Error::Conflict("protocol record revision changed".into()));
                        }
                        Ok(Self::body_key(current)?.map(str::to_owned))
                    }
                })?;
                match (condition, maybe_body) {
                    (StateCondition::Revision(_), None) => {
                        return Err(Error::Conflict("protocol record revision changed".into()));
                    }
                    (_, Some(Some(body))) => retired.push((key.as_slice(), body)),
                    _ => {}
                }
            }
            self.prepare_retirements(&snapshot, retired)?
        };
        let has_retirements = !retired_cleanup.is_empty();
        let mut ops = Vec::with_capacity(prepared.len() + retired_cleanup.op_count());
        retired_cleanup.push_ops(&mut ops);
        for (key, _, value) in &prepared {
            match value {
                Some(value) => ops.push(volume::KvOp::Put(key, value)),
                None => ops.push(volume::KvOp::Delete(key)),
            }
        }
        self.store.commit_kv_ops(&ops, crate::blob::WRITER_WAIT)?;
        if has_retirements {
            self.has_pending_cleanup.store(true, Ordering::Release);
        }
        let _ = self.clean_pending();
        Ok(())
    }
}
type PreparedMutation = (Vec<u8>, StateCondition, Option<Vec<u8>>);
enum FirstProbe {
    Inline(contracts::StateValue),
    NeedsSerializedReload,
}
enum DecodedRow {
    Inline(contracts::StateValue),
    Large {
        hash: ChunkId,
        length: usize,
        object: Box<ObjectInfo>,
    },
}
fn read_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| Error::Corruption("invalid protocol record slice length".into()))
}
fn read_u64(bytes: &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(read_array(bytes)?))
}
fn read_u128(bytes: &[u8]) -> Result<u128> {
    Ok(u128::from_be_bytes(read_array(bytes)?))
}
fn read_u16(bytes: &[u8]) -> Result<u16> {
    Ok(u16::from_be_bytes(read_array(bytes)?))
}
impl StateStore for Records {
    fn load(&self, key: &str) -> Result<Option<contracts::StateValue>> {
        let encoded = self.key(key, false)?;
        let probe = {
            let snapshot = self.store.snapshot()?;
            snapshot.get_with(&encoded, |row| Self::probe_inline(&snapshot, row))?
        };
        match probe {
            None => return Ok(None),
            Some(FirstProbe::Inline(value)) => return Ok(Some(value)),
            Some(FirstProbe::NeedsSerializedReload) => {}
        }
        // An earlier large-body pointer may have been retired: reload only after serialization.
        let _serial = self.lock()?;
        let decoded = {
            let snapshot = self.store.snapshot()?;
            snapshot.get_with(&encoded, |row| Self::decode_row(&snapshot, row))?
        };
        match decoded {
            None => Ok(None),
            Some(DecodedRow::Inline(value)) => Ok(Some(value)),
            Some(DecodedRow::Large {
                hash,
                length,
                object,
            }) => self.fetch_large_body(hash, length, &object).map(Some),
        }
    }
    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        let snapshot = self.store.snapshot()?;
        visit(&|key| {
            let Some(row) = snapshot.get(&self.key(key, false)?)? else {
                return Ok(None);
            };
            if Self::root_receipt(&row)?.is_some() {
                return Err(Error::Corruption("oversized inline protocol record".into()));
            }
            self.load_row(row).map(Some)
        })
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(Error::InvalidArgument(
                "protocol record exceeds configured bound".into(),
            ));
        }
        let encoded = self.key(key, false)?;
        if bytes.len() <= MAX_ATOMIC_STATE_BYTES {
            return self.apply(&[StateMutation {
                key: key.to_owned(),
                condition: StateCondition::Any,
                value: Some(bytes.to_vec()),
            }]);
        }
        let _serial = self.lock()?;
        self.clean_pending()?;
        let body_key = self.reserve_body(&encoded)?;
        let object = self.backing.put_object(
            SYSTEM_DATASET,
            &body_key,
            &mut Cursor::new(bytes),
            ObjectCondition::Missing,
            &[],
        )?;
        let ObjectReference::Blob(receipt) = object.reference else {
            return Err(Error::Corruption(
                "protocol backing is not immutable Blob data".into(),
            ));
        };
        let mut row = Vec::with_capacity(116 + body_key.len());
        row.extend([1, 1]);
        row.extend(ChunkId::from_bytes(bytes).0);
        row.extend((bytes.len() as u64).to_be_bytes());
        row.extend(receipt.dataset_id.0.to_be_bytes());
        row.extend(receipt.operation_id.0.to_be_bytes());
        row.extend(receipt.content_hash.0);
        row.extend(receipt.logical_bytes.to_be_bytes());
        row.extend(object.generation.to_be_bytes());
        row.extend(
            model::binary::checked_u16_len(body_key.len(), "protocol_body_key")?.to_be_bytes(),
        );
        row.extend(body_key.as_bytes());
        let retired = {
            let snapshot = self.store.snapshot()?;
            let mut list = Vec::new();
            if let Some(body) = snapshot
                .get_with(&encoded, |previous| {
                    Ok(Self::body_key(previous)?.map(str::to_owned))
                })?
                .flatten()
            {
                list.push((encoded.as_slice(), body));
            }
            self.prepare_retirements(&snapshot, list)?
        };
        let has_retirements = !retired.is_empty();
        let mut ops = Vec::with_capacity(1 + retired.op_count());
        retired.push_ops(&mut ops);
        ops.push(volume::KvOp::Put(&encoded, &row));
        self.store.commit_kv_ops(&ops, crate::blob::WRITER_WAIT)?;
        if has_retirements {
            self.has_pending_cleanup.store(true, Ordering::Release);
        }
        // Publication is authoritative. Failed cleanup is durable and retried before the next write.
        let _ = self.clean_pending();
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.apply(&[StateMutation {
            key: key.to_owned(),
            condition: StateCondition::Any,
            value: None,
        }])
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        if limit == 0 || limit > MAX_STATE_BATCH {
            return Err(Error::InvalidArgument("invalid state listing batch".into()));
        }
        let start = self.key(prefix, true)?;
        let cursor = after
            .map(|a| self.key(a, false))
            .transpose()?
            .filter(|a| a.as_slice() >= start.as_slice());
        let snapshot = self.store.snapshot()?;
        let lower = cursor.as_deref().unwrap_or(&start);
        let mut rows = Vec::with_capacity(limit + 1);
        if cursor.is_none() && snapshot.get_with(&start, |_| Ok(()))?.is_some() {
            rows.push(prefix.to_owned());
        }
        let mut cursor = lower.to_vec();
        let mut finished = false;
        while rows.len() <= limit && !finished {
            let page = snapshot.scan(Some(&cursor), (limit + 1 - rows.len()).min(128))?;
            if page.entries.is_empty() {
                break;
            }
            for (key, _) in &page.entries {
                cursor = key.clone();
                if !key.starts_with(&start) {
                    finished = true;
                    break;
                }
                let name = std::str::from_utf8(&key[self.prefix.len()..])
                    .map_err(|_| Error::Corruption("invalid protocol key encoding".into()))?;
                rows.push(name.to_owned());
                if rows.len() > limit {
                    break;
                }
            }
            if page.next_cursor.is_none() {
                break;
            }
        }
        let next_cursor = if rows.len() > limit {
            rows.pop();
            rows.last().cloned()
        } else {
            None
        };
        Ok(StatePage {
            keys: rows,
            next_cursor,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let _serial = self.lock()?;
        self.apply_locked(changes)
    }
}
