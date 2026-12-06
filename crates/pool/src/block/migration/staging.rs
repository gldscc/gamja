//! Durable import authority shared by local moves and owner RPC.
use super::*;
use contracts::block::{
    BlockImport, MAX_RELOCATION_SECTORS, RelocationChange, RelocationImport, RelocationRow,
    RelocationTicket,
};
use volume::{Export, tree::Mutation};

const RECORD_BYTES: usize = 48;

#[derive(Clone, Copy)]
struct Progress {
    revision: u64,
    sequence: u64,
    digest: [u8; 32],
}

impl Progress {
    fn encode(self) -> [u8; RECORD_BYTES] {
        let mut bytes = [0; RECORD_BYTES];
        bytes[..8].copy_from_slice(&self.revision.to_be_bytes());
        bytes[8..16].copy_from_slice(&self.sequence.to_be_bytes());
        bytes[16..].copy_from_slice(&self.digest);
        bytes
    }

    fn load(record: Option<Value>) -> Result<Self> {
        let value =
            record.ok_or_else(|| Error::conflict("destination has no live Block import"))?;
        // A prior local staging revision can only be resumed by creating a new ticket.
        let (sequence, digest) = match value.len() {
            8 => (0, [0; 32]),
            RECORD_BYTES => (
                model::binary::read_u64_be(&value[8..16])?,
                model::binary::read_bytes::<32>(&value[16..])?,
            ),
            _ => return Err(Error::Corruption("invalid Block import revision".into())),
        };
        Ok(Self {
            revision: model::binary::read_u64_be(&value[..8])?,
            sequence,
            digest,
        })
    }

    fn verify_cursor(self, revision: u64, sequence: u64) -> Result<Self> {
        if self.revision != revision || self.sequence != sequence {
            return Err(Error::conflict("Block import revision or sequence changed"));
        }
        Ok(self)
    }
}

impl NativeBlockShard {
    fn import_scope(&self, import: RelocationImport) -> Result<Scope> {
        if import.source_pool == self.store.id()
            || import.source_pool == [0; 16]
            || import.epoch.0 < 2
            || import.bytes == 0
            || !import.bytes.is_multiple_of(SECTOR_BYTES as u64)
        {
            return Err(Error::InvalidArgument("invalid Block import scope".into()));
        }
        import.attachment.validate()?;
        Scope::new(self.shard, import.volume)
    }

    fn import_limit(&self) -> usize {
        let limits = self.store.limits();
        // The writer checks State, INCOMING, and LIVE_COPY before replacing LIVE_COPY.
        let progress_bytes = SCOPE_BYTES + 3 * SECTOR_KEY_BYTES + RECORD_BYTES;
        let batch = limits.max_write_operations.saturating_sub(4).min(
            limits.max_write_bytes.saturating_sub(progress_bytes)
                / (SECTOR_KEY_BYTES + SECTOR_BYTES),
        );
        batch
            .min(MAX_RELOCATION_SECTORS)
            .min(self.max_io_bytes() / SECTOR_BYTES)
    }

    fn import_progress(
        &self,
        scope: &Scope,
        import: RelocationImport,
        mut get: impl FnMut(&[u8]) -> Result<Option<Value>>,
    ) -> Result<Progress> {
        let state = self.load_state(get(scope.key())?)?;
        if state.status != Status::Staging
            || state.owner_epoch != import.epoch
            || state.bytes != import.bytes
            || state.attachment != import.attachment
            || get(&scope.sector(INCOMING))?.as_deref() != Some(&import.source_pool)
        {
            return Err(Error::conflict(
                "Block destination does not match this import",
            ));
        }
        Progress::load(get(&scope.sector(LIVE_COPY))?)
    }

    fn commit_import_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
        input_reserved: bool,
    ) -> Result<()> {
        let scope = self.import_scope(import)?;
        if revision == 0
            || sequence == 0
            || changes.is_empty()
            || changes.len() > self.import_limit()
            || changes
                .windows(2)
                .any(|pair| pair[0].index >= pair[1].index)
            || changes
                .last()
                .is_some_and(|change| change.index >= import.bytes / SECTOR_BYTES as u64)
        {
            return Err(Error::InvalidArgument("invalid Block import batch".into()));
        }
        let mut digest = blake3::Hasher::new();
        let mut body_bytes = 0;
        for change in changes {
            digest.update(&change.index.to_be_bytes());
            digest.update(&[u8::from(change.data.is_some())]);
            if let Some(data) = change.data {
                digest.update(data);
                if !input_reserved {
                    body_bytes += data.len();
                }
            }
        }
        let digest = *digest.finalize().as_bytes();
        // Charge borrowed bodies and descriptors without copying the sectors into the overlay.
        let _memory = self.store.reserve_memory(
            body_bytes
                + (changes.len() + 1) * (SECTOR_KEY_BYTES + size_of::<Mutation<'_>>())
                + RECORD_BYTES,
        )?;
        let progress_key = scope.sector(LIVE_COPY);
        let progress = Progress {
            revision,
            sequence,
            digest,
        }
        .encode();
        let keys: Vec<_> = changes
            .iter()
            .map(|change| scope.sector(change.index))
            .collect();
        let mut edits = Vec::with_capacity(changes.len() + 1);
        edits.extend(keys.iter().zip(changes).map(|(key, change)| Mutation {
            key,
            value: change.data.map(<[u8; SECTOR_BYTES]>::as_slice),
        }));
        edits.push(Mutation {
            key: &progress_key,
            value: Some(&progress),
        });

        self.store
            .begin_write_wait(WRITE_WAIT)?
            .commit_sorted_if(&edits, |get| {
                let prior = self.import_progress(&scope, import, get)?;
                if prior.revision == revision
                    && prior.sequence == sequence
                    && prior.digest == digest
                {
                    return Ok(false);
                }
                prior.verify_cursor(revision, sequence - 1)?;
                Ok(true)
            })?;
        let view = self.store.snapshot()?;
        self.import_progress(&scope, import, |key| view.get(key))?
            .verify_cursor(revision, sequence)?;
        for change in changes {
            if view.get(&scope.sector(change.index))?.as_deref()
                != change.data.map(<[u8; SECTOR_BYTES]>::as_slice)
            {
                return Err(Error::Corruption("Block import readback differs".into()));
            }
        }
        Ok(())
    }
}

impl BlockImport for NativeBlockShard {
    fn begin_import(&self, import: RelocationImport, resume: bool) -> Result<RelocationTicket> {
        let scope = self.import_scope(import)?;
        let _guard = self.volume_locks.write(import.volume);
        let batch_sectors = self.import_limit();
        if batch_sectors == 0 {
            return Err(Error::ResourceExhausted("no Block import budget".into()));
        }
        let (revision, empty) = self.store.transaction_wait(WRITE_WAIT, |tx| {
            let (revision, empty) = if let Some(value) = tx.get(scope.key())? {
                let mut state = self.load_state(Some(value))?;
                if state.status != Status::Staging
                    || state.owner_epoch != import.epoch
                    || state.bytes != import.bytes
                    || state.attachment.generation > import.attachment.generation
                    || (state.attachment.generation == import.attachment.generation
                        && state.attachment != import.attachment)
                    || tx.get(&scope.sector(INCOMING))?.as_deref() != Some(&import.source_pool)
                {
                    return Err(Error::conflict(
                        "Block destination already has a different volume",
                    ));
                }
                let progress = Progress::load(tx.get(&scope.sector(LIVE_COPY))?)?;
                if state.attachment != import.attachment {
                    state.attachment = import.attachment;
                    tx.put(scope.key(), &state.encode())?;
                }
                (
                    progress
                        .revision
                        .checked_add(1)
                        .ok_or_else(|| Error::conflict("Block import revisions exhausted"))?,
                    false,
                )
            } else {
                if resume
                    || tx
                        .scan(Some(scope.key()), 1)?
                        .entries
                        .first()
                        .is_some_and(|(key, _)| key.starts_with(scope.key()))
                {
                    return Err(Error::conflict(
                        "Block destination has missing or unowned staging data",
                    ));
                }
                let mut state = State::new(import.epoch, import.bytes);
                state.status = Status::Staging;
                state.attachment = import.attachment;
                tx.put(&scope.sector(INCOMING), &import.source_pool)?;
                tx.put(scope.key(), &state.encode())?;
                (1, true)
            };
            tx.put(
                &scope.sector(LIVE_COPY),
                &Progress {
                    revision,
                    sequence: 0,
                    digest: [0; 32],
                }
                .encode(),
            )?;
            Ok((revision, empty))
        })?;
        Ok(RelocationTicket {
            revision,
            batch_sectors,
            empty,
        })
    }

    fn import_rows(
        &self,
        import: RelocationImport,
        revision: u64,
        after: Option<u64>,
    ) -> Result<Vec<RelocationRow>> {
        let scope = self.import_scope(import)?;
        let sectors = import.bytes / SECTOR_BYTES as u64;
        if after.is_some_and(|index| index >= sectors) {
            return Err(Error::InvalidArgument("invalid Block import cursor".into()));
        }
        let view = self.store.snapshot()?;
        let progress = self.import_progress(&scope, import, |key| view.get(key))?;
        progress.verify_cursor(revision, progress.sequence)?;
        let start = after.map(|index| scope.sector(index));
        let mut rows = Export::from_snapshot(
            &view,
            Some(
                start
                    .as_ref()
                    .map_or(scope.key().as_slice(), <[u8; SECTOR_KEY_BYTES]>::as_slice),
            ),
        )?;
        let limit = self.import_limit();
        let mut output = Vec::with_capacity(limit);
        for _ in 0..limit {
            let Some(row) = rows
                .next_row()?
                .filter(|row| row.key().starts_with(scope.key()))
            else {
                break;
            };
            let index = sector_index(row.key())?;
            if index & tier::FRAME_FLAG != 0 {
                break;
            }
            if index >= sectors || row.value().len() != SECTOR_BYTES {
                return Err(Error::Corruption("invalid staged Block sector".into()));
            }
            output.push(RelocationRow {
                index,
                digest: *blake3::hash(row.value()).as_bytes(),
            });
        }
        Ok(output)
    }

    fn import_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.commit_import_batch(import, revision, sequence, changes, false)
    }

    fn import_reserved_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.commit_import_batch(import, revision, sequence, changes, true)
    }

    fn check_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        let scope = self.import_scope(import)?;
        let view = self.store.snapshot()?;
        self.import_progress(&scope, import, |key| view.get(key))?
            .verify_cursor(revision, sequence)?;
        Ok(())
    }

    fn publish_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        let scope = self.import_scope(import)?;
        let _guard = self.volume_locks.write(import.volume);
        let view = self.store.snapshot()?;
        let progress = self
            .import_progress(&scope, import, |key| view.get(key))?
            .verify_cursor(revision, sequence)?;
        drop(view);
        self.publish_relocation_locked(
            &scope,
            import.epoch,
            import.source_pool,
            import.attachment,
            Some(&progress.encode()),
        )
    }
}

pub(super) fn sector_index(key: &[u8]) -> Result<u64> {
    let key: &[u8; SECTOR_KEY_BYTES] = key
        .try_into()
        .map_err(|_| Error::Corruption("invalid Block import sector key".into()))?;
    model::binary::read_u64_be(&key[SCOPE_BYTES..])
}
