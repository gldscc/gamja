//! Protocol control, lease, and handoff records stored in `_gamja.nfs.leases`.
use crate::wire::*;
use bytes::Bytes;
use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyScalar, PlatformTableClient,
    PutItemReq, ReturnValues, TableId, TableKey, platform_specs::nfs_leases_spec,
};
use model::ChunkId;
use std::{cell::RefCell, collections::BTreeMap};

pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ATOMIC_STATE_BYTES: usize = 60 * 1024;
const HANDOFF_TTL_SECS: u64 = 86_400;

pub(crate) struct Persistence {
    tables: PlatformTableClient,
    export_hex: String,
    revision: RefCell<Option<ChunkId>>,
}

impl Persistence {
    pub fn native(tables: PlatformTableClient, export: [u8; 16]) -> Self {
        Self {
            tables,
            export_hex: model::hex::encode(&export),
            revision: RefCell::new(None),
        }
    }

    fn table_id(&self) -> Result<TableId> {
        self.tables.ensure_table(&nfs_leases_spec()).map_err(error)
    }

    fn key(partition_key: &str, record_key: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(partition_key.to_owned()),
            sk: Some(KeyScalar::String(record_key.to_owned())),
        }
    }

    fn get_bytes(&self, partition_key: &str, record_key: &str) -> Result<Option<(Bytes, ChunkId)>> {
        let tid = self.table_id()?;
        let resp = self
            .tables
            .tables()
            .get_item(&GetItemReq {
                table_id: tid,
                key: Self::key(partition_key, record_key),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(error)?;
        let Some(item) = resp.item else {
            return Ok(None);
        };
        let Some(AttributeValue::B(val)) = item.get("val") else {
            return Err(NfsError(SERVERFAULT));
        };
        let rev = match item.get("rev") {
            Some(AttributeValue::B(b)) if b.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(b);
                ChunkId(arr)
            }
            _ => ChunkId::from_bytes(val),
        };
        Ok(Some((Bytes::from(val.clone()), rev)))
    }

    fn put_bytes(
        &self,
        partition_key: &str,
        record_key: &str,
        bytes: &[u8],
        ttl_secs: Option<u64>,
        condition: Option<ConditionExpr>,
    ) -> Result<ChunkId> {
        let tid = self.table_id()?;
        let rev = ChunkId::from_bytes(bytes);
        let mut item: Item = BTreeMap::from([
            (
                "partition_key".to_owned(),
                AttributeValue::S(partition_key.to_owned()),
            ),
            (
                "record_key".to_owned(),
                AttributeValue::S(record_key.to_owned()),
            ),
            ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
            ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        ]);
        if let Some(ttl) = ttl_secs {
            item.insert("ttl_secs".to_owned(), AttributeValue::N(ttl.to_string()));
        }
        self.tables
            .tables()
            .put_item(&PutItemReq {
                table_id: tid,
                item,
                condition,
                return_values: ReturnValues::None,
            })
            .map_err(error)?;
        Ok(rev)
    }

    fn delete_row(&self, partition_key: &str, record_key: &str) -> Result<()> {
        let tid = self.table_id()?;
        self.tables
            .tables()
            .delete_item(&DeleteItemReq {
                table_id: tid,
                key: Self::key(partition_key, record_key),
                condition: None,
                return_values: ReturnValues::None,
            })
            .map_err(error)?;
        Ok(())
    }

    pub fn load_control(&self) -> Result<Option<Bytes>> {
        let Some((raw, rev)) = self.get_bytes(&self.export_hex, "recovery")? else {
            *self.revision.borrow_mut() = None;
            return Ok(None);
        };
        let body = if raw.starts_with(model::binary::Magic::NfsStatePersistence.as_bytes()) {
            let (digest, length) = pointer(&raw)?;
            let record_key = format!("recovery-values/{}", model::hex::encode(&digest));
            let (bytes, _) = self
                .get_bytes(&self.export_hex, &record_key)?
                .ok_or(NfsError(SERVERFAULT))?;
            if bytes.len() != length || blake3::hash(&bytes).as_bytes() != &digest {
                return Err(NfsError(SERVERFAULT));
            }
            bytes
        } else {
            if raw.len() > 128 + 2048 * 32 + 256 {
                return Err(NfsError(RESOURCE));
            }
            raw
        };
        *self.revision.borrow_mut() = Some(rev);
        Ok(Some(body))
    }

    pub fn replace_control(&self, bytes: &[u8]) -> Result<()> {
        let previous = *self.revision.borrow();
        let raw = if bytes.len() > MAX_ATOMIC_STATE_BYTES {
            let digest = *blake3::hash(bytes).as_bytes();
            let record_key = format!("recovery-values/{}", model::hex::encode(&digest));
            if let Some((existing, _)) = self.get_bytes(&self.export_hex, &record_key)? {
                if existing.as_ref() != bytes {
                    return Err(NfsError(SERVERFAULT));
                }
            } else {
                self.put_bytes(&self.export_hex, &record_key, bytes, None, None)?;
            }
            pointer_bytes(bytes.len(), &digest)?
        } else {
            bytes.to_vec()
        };
        let condition = match previous {
            None => ConditionExpr {
                expression: "attribute_not_exists(partition_key)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            },
            Some(prev) => ConditionExpr {
                expression: "rev = :rev".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":rev".to_owned(),
                    AttributeValue::B(prev.0.to_vec()),
                )]),
            },
        };
        let new_rev = self.put_bytes(&self.export_hex, "recovery", &raw, None, Some(condition))?;
        *self.revision.borrow_mut() = Some(new_rev);
        Ok(())
    }

    pub fn put_client_lease(&self, identity: [u8; 32], ttl_secs: u64) -> Result<()> {
        let pk = format!("{}:{}", self.export_hex, model::hex::encode(&identity));
        let _ = self.put_bytes(&pk, "lease", &identity, Some(ttl_secs), None)?;
        Ok(())
    }

    pub fn remove_client_lease(&self, identity: [u8; 32]) -> Result<()> {
        let pk = format!("{}:{}", self.export_hex, model::hex::encode(&identity));
        self.delete_row(&pk, "lease")
    }

    pub fn save_handoff(&self, id: [u8; 16], bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(NfsError(RESOURCE));
        }
        if let Some(existing) = self.load_handoff(id)? {
            if existing.as_ref() != bytes {
                return Err(NfsError(SERVERFAULT));
            }
            return Ok(());
        }
        let id_hex = model::hex::encode(&id);
        let ttl = model::time::now_secs().saturating_add(HANDOFF_TTL_SECS);
        if bytes.len() <= MAX_ATOMIC_STATE_BYTES {
            self.put_bytes(
                &self.export_hex,
                &format!("handoff/{id_hex}"),
                bytes,
                Some(ttl),
                None,
            )?;
            return Ok(());
        }
        for (idx, chunk) in bytes.chunks(MAX_ATOMIC_STATE_BYTES).enumerate() {
            self.put_bytes(
                &self.export_hex,
                &format!("handoff/{id_hex}/part/{idx:06}"),
                chunk,
                Some(ttl),
                None,
            )?;
        }
        let digest = *blake3::hash(bytes).as_bytes();
        let manifest = pointer_bytes(bytes.len(), &digest)?;
        self.put_bytes(
            &self.export_hex,
            &format!("handoff/{id_hex}"),
            &manifest,
            Some(ttl),
            None,
        )?;
        Ok(())
    }

    pub fn load_handoff(&self, id: [u8; 16]) -> Result<Option<Bytes>> {
        let id_hex = model::hex::encode(&id);
        let Some((raw, _)) = self.get_bytes(&self.export_hex, &format!("handoff/{id_hex}"))? else {
            return Ok(None);
        };
        if raw.len() == 76 && raw.starts_with(model::binary::Magic::NfsStatePersistence.as_bytes())
        {
            let (digest, total_len) = handoff_pointer(&raw)?;
            let mut out = Vec::with_capacity(total_len);
            let num_parts = total_len.div_ceil(MAX_ATOMIC_STATE_BYTES);
            for idx in 0..num_parts {
                let (part, _) = self
                    .get_bytes(&self.export_hex, &format!("handoff/{id_hex}/part/{idx:06}"))?
                    .ok_or(NfsError(SERVERFAULT))?;
                out.extend_from_slice(&part);
            }
            if out.len() != total_len || blake3::hash(&out).as_bytes() != &digest {
                return Err(NfsError(SERVERFAULT));
            }
            return Ok(Some(Bytes::from(out)));
        }
        if raw.len() > MAX_STATE_BYTES {
            return Err(NfsError(RESOURCE));
        }
        Ok(Some(raw))
    }

    pub fn remove_handoff(&self, id: [u8; 16]) -> Result<()> {
        let id_hex = model::hex::encode(&id);
        let key = format!("handoff/{id_hex}");
        if let Some((raw, _)) = self.get_bytes(&self.export_hex, &key)?
            && raw.len() == 76
            && raw.starts_with(model::binary::Magic::NfsStatePersistence.as_bytes())
            && let Ok((_, total_len)) = handoff_pointer(&raw)
        {
            let num_parts = total_len.div_ceil(MAX_ATOMIC_STATE_BYTES);
            for idx in 0..num_parts {
                let _ =
                    self.delete_row(&self.export_hex, &format!("handoff/{id_hex}/part/{idx:06}"));
            }
        }
        self.delete_row(&self.export_hex, &key)
    }
}

fn pointer_bytes(len: usize, digest: &[u8; 32]) -> Result<Vec<u8>> {
    let bytes_len = u32::try_from(len).map_err(|_| NfsError(RESOURCE))?;
    let mut raw = model::binary::Magic::NfsStatePersistence
        .as_bytes()
        .to_vec();
    raw.extend_from_slice(&bytes_len.to_be_bytes());
    raw.extend_from_slice(digest);
    let checksum = blake3::hash(&raw);
    raw.extend_from_slice(checksum.as_bytes());
    Ok(raw)
}

fn pointer_inner(bytes: &[u8], max_len: usize) -> Result<([u8; 32], usize)> {
    if bytes.len() != 76
        || &bytes[..8] != model::binary::Magic::NfsStatePersistence.as_bytes()
        || blake3::hash(&bytes[..44]).as_bytes() != &bytes[44..]
    {
        return Err(NfsError(SERVERFAULT));
    }
    let mut cursor = model::binary::ByteCursor::new(&bytes[8..44]);
    let length = cursor.read_u32_be().map_err(|_| NfsError(SERVERFAULT))? as usize;
    if length > max_len {
        return Err(NfsError(SERVERFAULT));
    }
    let digest = cursor
        .read_bytes::<32>()
        .map_err(|_| NfsError(SERVERFAULT))?;
    Ok((digest, length))
}

fn pointer(bytes: &[u8]) -> Result<([u8; 32], usize)> {
    pointer_inner(bytes, 128 + 2048 * 32 + 256)
}

fn handoff_pointer(bytes: &[u8]) -> Result<([u8; 32], usize)> {
    pointer_inner(bytes, MAX_STATE_BYTES)
}

/// Status of a protocol-state store failure.
fn error(error: model::Error) -> NfsError {
    match error {
        model::Error::Conflict(_) => NfsError(STALE_CLIENTID),
        model::Error::Corruption(_) => NfsError(SERVERFAULT),
        other => other.into(),
    }
}

#[cfg(test)]
mod error_tests {
    use super::*;
    use contracts::files::FilesError;

    #[test]
    fn table_store_errors_pre_match_cas_and_corruption_then_use_the_authority() {
        for (store_error, status) in [
            (model::Error::conflict("revision moved"), STALE_CLIENTID),
            (model::Error::from(FilesError::Exists), STALE_CLIENTID),
            (model::Error::corruption("crc"), SERVERFAULT),
            (model::Error::NotFound, NOENT),
            (model::Error::Unauthorized, ACCESS),
            (model::Error::resource_exhausted("quota"), RESOURCE),
            (model::Error::from(FilesError::NoSpace), NOSPC),
            (
                model::Error::Io(std::io::Error::new(std::io::ErrorKind::StorageFull, "full")),
                NOSPC,
            ),
            (model::Error::outcome_unknown("lost"), IO),
        ] {
            let label = store_error.to_string();
            assert_eq!(error(store_error), NfsError(status), "{label}");
        }
    }
}
