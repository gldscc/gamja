//! Copy logical sectors from a COW Block owner snapshot.
use super::*;
use volume::Export;

#[derive(PartialEq, Eq)]
pub(super) struct Sector {
    pub(super) index: u64,
    pub(super) page: [u8; SECTOR_BYTES],
}

pub(super) struct Sectors<'a> {
    owner: &'a NativeBlockShard,
    scope: &'a Scope,
    limit: u64,
    rows: Export,
    cold: tier::ReadFrames,
}

impl<'a> Sectors<'a> {
    pub(super) fn at(
        owner: &'a NativeBlockShard,
        scope: &'a Scope,
        bytes: u64,
        view: volume::Snapshot,
    ) -> Result<Self> {
        Ok(Self {
            owner,
            scope,
            limit: bytes / SECTOR_BYTES as u64,
            rows: view.export(Some(scope.key()))?,
            cold: tier::ReadFrames::default(),
        })
    }

    pub(super) fn open(owner: &'a NativeBlockShard, scope: &'a Scope, bytes: u64) -> Result<Self> {
        Self::at(owner, scope, bytes, owner.store.snapshot()?)
    }

    pub(super) fn next(&mut self) -> Result<Option<Sector>> {
        let Some(row) = self
            .rows
            .next_row()?
            .filter(|row| row.key().starts_with(self.scope.key()))
        else {
            return Ok(None);
        };
        let key: &[u8; SECTOR_KEY_BYTES] = row.key().try_into().map_err(|_| invalid_sector())?;
        let index = model::binary::read_u64_be(&key[SCOPE_BYTES..])?;
        if index & tier::FRAME_FLAG != 0 {
            // Frames and move witnesses sort after all logical sectors.
            return Ok(None);
        }
        if index >= self.limit {
            return Err(invalid_sector());
        }
        let mut page = [0; SECTOR_BYTES];
        if row.value().len() == SECTOR_BYTES {
            page.copy_from_slice(row.value());
        } else {
            self.cold.sector(
                self.rows.snapshot(),
                tier::SectorRead {
                    slab: self.owner.slab.as_ref(),
                    scope: self.scope,
                    index,
                    limit: self.limit,
                },
                row.value(),
                &mut page,
            )?;
        }
        Ok(Some(Sector { index, page }))
    }

    pub(super) fn has_data(&mut self) -> Result<bool> {
        Ok(self.next()?.is_some())
    }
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
                    return Err(Error::conflict("staged Block sector differs from source"));
                }
                prior = match prior_rows.as_mut() {
                    Some(rows) => rows.next()?,
                    None => None,
                };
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
