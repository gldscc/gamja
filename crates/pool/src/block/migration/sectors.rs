//! Copy logical sectors. Journal references always resolve on their originating Pool.
use super::*;
use volume::{Export, journal::CheckpointedPages};

#[derive(PartialEq, Eq)]
pub(super) struct Sector {
    pub(super) index: u64,
    pub(super) page: [u8; SECTOR_BYTES],
}

enum Rows {
    Direct(Export),
    Journal(CheckpointedPages),
    Checkpoint(CheckpointedPages),
}

pub(super) struct Sectors<'a> {
    owner: &'a NativeBlockShard,
    scope: &'a Scope,
    limit: u64,
    rows: Rows,
    cold: cold::ReadFrames,
}

impl<'a> Sectors<'a> {
    pub(super) fn cow(
        owner: &'a NativeBlockShard,
        scope: &'a Scope,
        bytes: u64,
        view: volume::Snapshot,
    ) -> Result<Self> {
        Ok(Self {
            owner,
            scope,
            limit: bytes / SECTOR_BYTES as u64,
            rows: Rows::Direct(view.export(Some(scope.key()))?),
            cold: cold::ReadFrames::default(),
        })
    }

    pub(super) fn at(
        owner: &'a NativeBlockShard,
        scope: &'a Scope,
        bytes: u64,
        view: volume::Snapshot,
    ) -> Result<Self> {
        let Some(journal) = &owner.journal else {
            return Self::cow(owner, scope, bytes, view);
        };
        Ok(Self {
            owner,
            scope,
            limit: bytes / SECTOR_BYTES as u64,
            rows: Rows::Checkpoint(journal.index.checkpointed_pages_at(view, scope.key())?),
            cold: cold::ReadFrames::default(),
        })
    }

    pub(super) fn open(owner: &'a NativeBlockShard, scope: &'a Scope, bytes: u64) -> Result<Self> {
        let rows = if let Some(journal) = &owner.journal {
            Rows::Journal(journal.index.checkpointed_pages(scope.key())?)
        } else {
            #[cfg(feature = "journal-pipeline-experiment")]
            if let Some(journal) = &owner.pipeline {
                return Ok(Self {
                    owner,
                    scope,
                    limit: bytes / SECTOR_BYTES as u64,
                    cold: cold::ReadFrames::default(),
                    rows: Rows::Journal(
                        journal
                            .index
                            .read()
                            .map_err(|_| pipeline::poisoned())?
                            .checkpointed_pages(scope.key())?,
                    ),
                });
            }
            return Self::cow(owner, scope, bytes, owner.store.snapshot()?);
        };
        Ok(Self {
            owner,
            scope,
            limit: bytes / SECTOR_BYTES as u64,
            rows,
            cold: cold::ReadFrames::default(),
        })
    }

    pub(super) fn next(&mut self) -> Result<Option<Sector>> {
        let mut key = [0; SECTOR_KEY_BYTES];
        let mut page = [0; SECTOR_BYTES];
        let len = match &mut self.rows {
            Rows::Direct(rows) => {
                let Some(row) = rows
                    .next_row()?
                    .filter(|row| row.key().starts_with(self.scope.key()))
                else {
                    return Ok(None);
                };
                if row.key().len() != key.len() {
                    return Err(invalid_sector());
                }
                key.copy_from_slice(row.key());
                let index =
                    u64::from_be_bytes(key[SCOPE_BYTES..].try_into().expect("sector key size"));
                if index & cold::FRAME_FLAG != 0 {
                    // Frames and move witnesses sort after all logical sectors.
                    return Ok(None);
                }
                if row.value().len() == SECTOR_BYTES {
                    page.copy_from_slice(row.value());
                } else {
                    self.cold.sector(
                        rows.snapshot(),
                        self.scope,
                        index,
                        self.limit,
                        row.value(),
                        &mut page,
                    )?;
                }
                key.len()
            }
            Rows::Checkpoint(rows) => {
                let journal = self.owner.journal.as_ref().expect("checkpoint source");
                let Some((len, row)) = rows.next_row(&mut key)? else {
                    return Ok(None);
                };
                journal.read_relocation_page(row.value(), &mut page)?;
                len
            }
            Rows::Journal(rows) => {
                let Some((len, row)) = rows.next_row(&mut key)? else {
                    return Ok(None);
                };
                if let Some(journal) = &self.owner.journal {
                    journal.index.read_checkpointed_page(&row, &mut page)?;
                }
                #[cfg(feature = "journal-pipeline-experiment")]
                if let Some(journal) = &self.owner.pipeline {
                    journal
                        .index
                        .read()
                        .map_err(|_| pipeline::poisoned())?
                        .read_checkpointed_page(&row, &mut page)?;
                }
                len
            }
        };
        if len != SECTOR_KEY_BYTES {
            return Err(invalid_sector());
        }
        let index = u64::from_be_bytes(key[SCOPE_BYTES..].try_into().expect("sector key size"));
        if index >= self.limit {
            return Err(invalid_sector());
        }
        Ok(Some(Sector { index, page }))
    }

    pub(super) fn has_data(&mut self) -> Result<bool> {
        Ok(self.next()?.is_some())
    }
}

pub(super) fn checkpoint(owner: &NativeBlockShard) -> Result<()> {
    if let Some(journal) = &owner.journal {
        journal.checkpoint_all()?;
    }
    #[cfg(feature = "journal-pipeline-experiment")]
    if let Some(journal) = &owner.pipeline {
        journal
            .index
            .write()
            .map_err(|_| pipeline::poisoned())?
            .update_pages(
                volume::budget::WriteCost {
                    operations: 0,
                    bytes: 0,
                },
                |_| Ok(()),
            )?;
    }
    Ok(())
}

pub(super) fn copy(
    mut source: Sectors<'_>,
    mut target: Sectors<'_>,
    batch_limit: usize,
    boundary: &mut impl FnMut() -> Result<()>,
) -> Result<()> {
    let owner = target.owner;
    let scope = target.scope;
    let _memory = owner
        .store
        .reserve_memory(batch_limit * std::mem::size_of::<Sector>())?;
    let mut batch = Vec::with_capacity(batch_limit);
    let mut prior = target.next()?;
    let mut prior_rows = prior.is_some().then_some(target);
    while let Some(sector) = source.next()? {
        match prior.as_ref().map(|p| p.index.cmp(&sector.index)) {
            Some(std::cmp::Ordering::Less) => return Err(invalid_sector()),
            Some(std::cmp::Ordering::Equal) => {
                if prior.as_ref() != Some(&sector) {
                    return Err(conflict("staged Block sector differs from source"));
                }
                prior = prior_rows.as_mut().expect("open staged stream").next()?;
                if prior.is_none() {
                    prior_rows = None;
                }
                continue;
            }
            _ => batch.push(sector),
        }
        if batch.len() == batch_limit {
            put_batch(owner, scope, &batch)?;
            batch.clear();
            boundary()?;
        }
    }
    if prior.is_some() {
        return Err(invalid_sector());
    }
    if !batch.is_empty() {
        put_batch(owner, scope, &batch)?;
    }
    boundary()
}

fn put_batch(owner: &NativeBlockShard, scope: &Scope, batch: &[Sector]) -> Result<()> {
    if let Some(journal) = &owner.journal {
        return journal.index.update_checkpointed_pages(|put| {
            for sector in batch {
                put(&scope.sector(sector.index), Some(&sector.page))?;
            }
            Ok(())
        });
    }
    #[cfg(feature = "journal-pipeline-experiment")]
    if let Some(journal) = &owner.pipeline {
        let cost = volume::budget::WriteCost {
            operations: batch.len(),
            bytes: batch.len()
                * (volume::journal::PipelinePageIndex::key_overhead()
                    + SECTOR_KEY_BYTES
                    + SECTOR_BYTES),
        };
        return journal
            .index
            .write()
            .map_err(|_| pipeline::poisoned())?
            .update_pages(cost, |put| {
                for sector in batch {
                    put(&scope.sector(sector.index), Some(&sector.page))?;
                }
                Ok(())
            });
    }
    owner.store.transaction_wait(WRITE_WAIT, |tx| {
        for sector in batch {
            tx.put(&scope.sector(sector.index), &sector.page)?;
        }
        Ok(())
    })
}

pub(super) fn verify(mut source: Sectors<'_>, mut target: Sectors<'_>) -> Result<()> {
    loop {
        let original = source.next()?;
        if original != target.next()? {
            return Err(Error::Corruption(
                "Block move verification differs from source".into(),
            ));
        }
        if original.is_none() {
            return Ok(());
        }
    }
}

fn invalid_sector() -> Error {
    Error::Corruption("unexpected sector in Block move".into())
}
