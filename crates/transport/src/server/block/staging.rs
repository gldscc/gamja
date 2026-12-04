//! Decode bounded Block staging commands after Block administration authentication.
use crate::wire::{Decoder, Encoder, block};
use contracts::block::{
    BlockImport, MAX_RELOCATION_SECTORS, RelocationChange, RelocationImport, SECTOR_BYTES,
};
use model::{Error, Result};

pub(super) fn dispatch(
    target: &dyn BlockImport,
    command: u8,
    import: RelocationImport,
    mut d: Decoder<'_>,
    input_reserved: bool,
) -> Result<Vec<u8>> {
    let mut response = Encoder::response();
    match command {
        block::BEGIN_IMPORT => {
            let resume = block::flag(&mut d)?;
            d.finish()?;
            let ticket = target.begin_import(import, resume)?;
            if ticket.revision == 0 || !(1..=MAX_RELOCATION_SECTORS).contains(&ticket.batch_sectors)
            {
                return Err(Error::Corruption("invalid Block import ticket".into()));
            }
            response.u64(ticket.revision);
            response.u8(model::binary::checked_u8_len(
                ticket.batch_sectors,
                "block import batch sectors",
            )?);
            response.u8(u8::from(ticket.empty));
        }
        block::IMPORT_ROWS => {
            let revision = d.u64()?;
            let after = block::flag(&mut d)?.then(|| d.u64()).transpose()?;
            d.finish()?;
            let rows = target.import_rows(import, revision, after)?;
            if rows.len() > MAX_RELOCATION_SECTORS {
                return Err(Error::Corruption(
                    "Block import backend exceeded row limit".into(),
                ));
            }
            response.u8(model::binary::checked_u8_len(
                rows.len(),
                "block import rows",
            )?);
            for row in rows {
                response.u64(row.index);
                response.fixed(&row.digest);
            }
        }
        block::IMPORT_BATCH => {
            let revision = d.u64()?;
            let sequence = d.u64()?;
            let count = d.u8()? as usize;
            if !(1..=MAX_RELOCATION_SECTORS).contains(&count) {
                return Err(Error::InvalidArgument(
                    "invalid Block import batch size".into(),
                ));
            }
            let mut changes = Vec::with_capacity(count);
            for _ in 0..count {
                let index = d.u64()?;
                let data = block::flag(&mut d)?
                    .then(|| {
                        d.take(SECTOR_BYTES).and_then(|s| {
                            s.try_into().map_err(|_| {
                                Error::InvalidArgument("expected exact sector width".into())
                            })
                        })
                    })
                    .transpose()?;
                changes.push(RelocationChange { index, data });
            }
            d.finish()?;
            if input_reserved {
                target.import_reserved_batch(import, revision, sequence, &changes)?;
            } else {
                target.import_batch(import, revision, sequence, &changes)?;
            }
        }
        block::CHECK_IMPORT | block::PUBLISH_IMPORT => {
            let revision = d.u64()?;
            let sequence = d.u64()?;
            d.finish()?;
            if command == block::CHECK_IMPORT {
                target.check_import(import, revision, sequence)?;
            } else {
                target.publish_import(import, revision, sequence)?;
            }
        }
        _ => {
            return Err(Error::InvalidArgument(
                "unknown Block import command".into(),
            ));
        }
    }
    response.finish()
}
