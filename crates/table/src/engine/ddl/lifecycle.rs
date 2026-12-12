//! Durable drop visibility and publication ordering across engines sharing a Store.
use super::*;
use contracts::table::TABLE_KEY_PREFIX;
use parking_lot::RwLock;
use volume::Snapshot;

pub(in crate::engine) fn dropping_key(id: TableId) -> Result<Vec<u8>> {
    keys::global_meta_key(&[b"dropping/".as_slice(), &id.get().to_be_bytes()].concat())
}

pub(in crate::engine) fn check_visible(snap: &Snapshot, id: TableId) -> Result<()> {
    let key = dropping_key(id)?;
    if snap.may_contain_key(&key) && snap.get_with(&key, |_| Ok(()))?.is_some() {
        return Err(Error::NotFound);
    }
    Ok(())
}

pub(in crate::engine) fn check_cached(snap: &Snapshot, id: TableId) -> Result<()> {
    // A peer can finalize via the overlay without changing the local cache epoch.
    snap.get_with(&keys::meta_key(id, b"schema")?, |_| Ok(()))?
        .ok_or(Error::NotFound)
}

pub(super) struct DeleteTablePlan {
    pub(super) marker: Vec<u8>,
    pub(super) incarnation: [u8; 8],
    pub(super) local_schema_key: Vec<u8>,
    pub(super) global_id_key: Vec<u8>,
    pub(super) global_name_key: Vec<u8>,
    pub(super) global_generation_key: Vec<u8>,
}

impl DeleteTablePlan {
    pub(super) fn stage_catalog_delete(
        &self,
        tx: &mut write_tx::TableWriteTx,
        table_id: TableId,
    ) -> Result<()> {
        // A damaged cursor must never hide an undeleted row or release intent.
        let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
        let remaining = snap.scan_prefix(&keys::table_prefix(table_id)?, None, 2)?;
        if remaining.entries.len() != 1 || remaining.entries[0].0 != self.local_schema_key {
            return Err(Error::corruption("drop cursor skipped table keys"));
        }
        tx.delete(&self.marker)?;
        tx.delete(&self.local_schema_key)?;
        tx.delete(&self.global_id_key)?;
        if tx.get(&self.global_generation_key)?.is_some() {
            tx.delete(&self.global_generation_key)?;
        }
        if tx.get(&self.global_name_key)?.as_deref() == Some(&table_id.get().to_be_bytes()[..]) {
            tx.delete(&self.global_name_key)?;
        }
        Ok(())
    }

    pub(super) fn mark(&self, tx: &mut write_tx::TableWriteTx, cursor: &[u8]) -> Result<()> {
        tx.put(
            &self.marker,
            &[self.incarnation.as_slice(), cursor].concat(),
        )
    }

    pub(super) fn resume(&self, snap: &Snapshot, prefix: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(raw) = snap.get(&self.marker)? else {
            let current = snap
                .get_with(&self.local_schema_key, decode_table_schema)?
                .ok_or(Error::NotFound)?;
            if current.incarnation.to_be_bytes() != self.incarnation {
                return Err(Error::Conflict("table replaced before drop".into()));
            }
            return Ok(None);
        };
        let cursor = raw
            .strip_prefix(self.incarnation.as_slice())
            .ok_or_else(|| Error::corruption("drop incarnation mismatch"))?;
        if !cursor.is_empty() && !cursor.starts_with(prefix) {
            return Err(Error::corruption("drop cursor outside table"));
        }
        Ok(Some(cursor.to_vec()))
    }
}

// Independent TableEngine handles can share one primary Store but have distinct
// combiners. Take this barrier last, only through publication. Ordinary commits
// run concurrently. Writer fencing across primary changes belongs to the port.
static PUBLICATION: [RwLock<()>; 256] = [const { RwLock::new(()) }; 256];

impl TableEngine {
    pub(in crate::engine) fn publication_barrier(&self) -> &'static RwLock<()> {
        &PUBLICATION[usize::from(self.store.id()[0])]
    }

    pub(in crate::engine) fn check_publication(
        &self,
        ctx: &WriteContext,
        tx: &write_tx::TableWriteTx,
    ) -> Result<()> {
        let before = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
        let now = self.store.snapshot()?;
        if ctx.kind == WriteOpKind::DeleteTable {
            let marker = dropping_key(ctx.table_id)?;
            unchanged(before, &now, &marker)?;
            let key = keys::meta_key(ctx.table_id, b"schema")?;
            unchanged(before, &now, &key)?;
            if tx.staged_table_ops().any(|(k, put)| !put && k == key) {
                let schema = before
                    .get_with(&key, decode_table_schema)?
                    .ok_or(Error::NotFound)?;
                unchanged(before, &now, &global_table_name_key(&schema.name)?)?;
            }
            return Ok(());
        }
        let check = |id| {
            check_visible(&now, id)?;
            unchanged(before, &now, &keys::meta_key(id, b"schema")?)
        };
        if ctx.table_id.get() != 0 {
            check(ctx.table_id)?;
        }
        // Include secondary tables in multi-table batches, skipping global metadata.
        let mut last = ctx.table_id;
        for (key, _) in tx.staged_table_ops() {
            if let Some((bytes, _)) = key[TABLE_KEY_PREFIX.len()..].split_first_chunk::<8>() {
                let id = TableId(u64::from_be_bytes(*bytes));
                if id.get() != 0 && id != last && id != ctx.table_id {
                    check(id)?;
                    last = id;
                }
            }
        }
        Ok(())
    }
}

fn unchanged(before: &Snapshot, now: &Snapshot, key: &[u8]) -> Result<()> {
    let same = before.get_with(key, |old| {
        Ok(now.get_with(key, |new| Ok(old == new))? == Some(true))
    })?;
    if match same {
        Some(equal) => equal,
        None => now.get_with(key, |_| Ok(()))?.is_none(),
    } {
        return Ok(());
    }
    Err(Error::Conflict(
        "table lifecycle changed before commit".into(),
    ))
}
