//! Offline transfer from the legacy Block index into the unified Block tree.
use super::{
    SCOPE_BYTES, SECTOR_BYTES, SECTOR_KEY_BYTES, Scope, State, Status, WRITE_WAIT,
    format::{PREFIX, load},
    journal::{Journal, OWNER_KEY},
};
use contracts::routing::ShardId;
use model::{Error, Result};
use std::{path::Path, sync::Arc};
use volume::{Store, Transaction};

pub(crate) struct LegacyIndex {
    shard: ShardId,
    journal: Journal,
}

struct Page {
    key: [u8; SECTOR_KEY_BYTES],
    bytes: [u8; SECTOR_BYTES],
}

impl LegacyIndex {
    pub(crate) fn open(store: Arc<Store>, path: &Path) -> Result<Self> {
        if !super::has_legacy_journal(&store)? {
            return Err(Error::Conflict(
                "Block migration has no source journal".into(),
            ));
        }
        let raw = store.get(OWNER_KEY)?.ok_or_else(corrupt)?;
        let shard = ShardId(u32::from_be_bytes(
            raw.as_ref().try_into().map_err(|_| corrupt())?,
        ));
        let journal = Journal::open(store, shard, path)?;
        Ok(Self { shard, journal })
    }

    /// Reject conflicting target rows and moves before fencing the old owner.
    pub(crate) fn validate_source(&self, store: &Store) -> Result<()> {
        visit_states(store, |scope, state| {
            if !state.journal {
                return Ok(());
            }
            self.validate_scope(scope, state)?;
            let page = store.scan(Some(scope.key()), 1)?;
            if let Some((key, _)) = page.entries.first()
                && key.starts_with(scope.key())
            {
                let index = sector_index(key)?;
                if index < state.bytes / SECTOR_BYTES as u64 {
                    return Err(Error::Conflict(
                        "Block migration target already contains sectors".into(),
                    ));
                }
            }
            Ok(())
        })
    }

    /// The caller has durably fenced all non-migration opens of this Store.
    pub(crate) fn move_pages(&self, store: &Store) -> Result<()> {
        self.journal.checkpoint_all()?;
        let limits = store.limits();
        let row_cost = SECTOR_BYTES + 2 * SECTOR_KEY_BYTES + self.journal.key_overhead();
        let batch = (limits.max_write_operations / 2)
            .min(limits.max_write_bytes / row_cost)
            .min(32);
        if batch == 0 {
            return Err(Error::ResourceExhausted(
                "no Block migration batch budget".into(),
            ));
        }
        let _memory = store.reserve_memory(batch * size_of::<Page>())?;
        let mut pages = Vec::new();
        pages.try_reserve_exact(batch).map_err(|_| {
            Error::ResourceExhausted("Block migration buffer allocation failed".into())
        })?;
        while self.move_batch(store, batch, &mut pages)? != 0 {}

        // Every migrated sector is in the direct tree before switching any
        // volume. Retrying skips volumes whose state already switched.
        visit_states(store, |scope, mut state| {
            if state.journal {
                self.validate_scope(scope, state)?;
                state.journal = false;
                store.transaction_wait(WRITE_WAIT, |tx| tx.put(scope.key(), &state.encode()))?;
            }
            Ok(())
        })
    }

    fn move_batch(&self, store: &Store, batch: usize, pages: &mut Vec<Page>) -> Result<usize> {
        let prefix = Scope::shard_prefix(self.shard);
        pages.clear();
        let mut rows = self.journal.index.checkpointed_pages(&prefix)?;
        let mut last_scope = None::<([u8; SCOPE_BYTES], u64)>;
        for _ in 0..batch {
            let mut page = Page {
                key: [0; SECTOR_KEY_BYTES],
                bytes: [0; SECTOR_BYTES],
            };
            let Some((len, row)) = rows.next_row(&mut page.key)? else {
                break;
            };
            if len != SECTOR_KEY_BYTES {
                return Err(corrupt());
            }
            let scope = Scope::from_sector_key(&page.key);
            let sectors = if let Some((key, sectors)) = last_scope
                && &key == scope.key()
            {
                sectors
            } else {
                let state = load(store.get(scope.key())?)?;
                if !state.journal {
                    return Err(corrupt());
                }
                self.validate_scope(&scope, state)?;
                let sectors = state.bytes / SECTOR_BYTES as u64;
                last_scope = Some((*scope.key(), sectors));
                sectors
            };
            let index = sector_index(&page.key)?;
            if index >= sectors {
                return Err(corrupt());
            }
            self.journal
                .index
                .read_checkpointed_page(&row, &mut page.bytes)?;
            pages.push(page);
        }
        drop(rows);
        if pages.is_empty() {
            return Ok(0);
        }
        store.transaction_wait(WRITE_WAIT, |tx| {
            for page in pages.iter() {
                tx.put(&page.key, &page.bytes)?;
                self.journal
                    .index
                    .stage_remove_checkpointed_page(tx, &page.key)?;
            }
            Ok(())
        })?;
        Ok(pages.len())
    }

    #[cfg(test)]
    pub(crate) fn move_first_page(&self, store: &Store) -> Result<usize> {
        self.journal.checkpoint_all()?;
        let _memory = store.reserve_memory(size_of::<Page>())?;
        self.move_batch(store, 1, &mut Vec::with_capacity(1))
    }

    pub(crate) fn retire(&self, tx: &mut Transaction<'_>) -> Result<()> {
        self.journal.index.stage_retire_empty_index(tx)?;
        tx.delete(OWNER_KEY)
    }

    fn validate_scope(&self, scope: &Scope, state: State) -> Result<()> {
        if !scope.key().starts_with(&Scope::shard_prefix(self.shard)) {
            return Err(corrupt());
        }
        if matches!(state.status, Status::MovingOut | Status::Staging) {
            return Err(Error::Conflict(
                "finish Block relocation before journal migration".into(),
            ));
        }
        Ok(())
    }
}

fn visit_states(store: &Store, mut visit: impl FnMut(&Scope, State) -> Result<()>) -> Result<()> {
    let mut after = PREFIX.to_vec();
    loop {
        let page = store.scan(Some(&after), 1)?;
        let Some((key, value)) = page.entries.first() else {
            return Ok(());
        };
        if !key.starts_with(PREFIX) {
            return Ok(());
        }
        if key.len() != SCOPE_BYTES {
            return Err(corrupt());
        }
        let scope = Scope::from_sector_key(key);
        visit(&scope, State::decode(value)?)?;
        after.clear();
        after.extend_from_slice(&scope.sector(u64::MAX));
    }
}

fn sector_index(key: &[u8]) -> Result<u64> {
    if key.len() != SECTOR_KEY_BYTES {
        return Err(corrupt());
    }
    Ok(u64::from_be_bytes(key[SCOPE_BYTES..].try_into().unwrap()))
}

fn corrupt() -> Error {
    Error::Corruption("invalid Block journal migration source".into())
}
