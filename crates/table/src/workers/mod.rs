//! Background workers: `TtlReaper`, `SpfreshMaintainer`, and `GsiApplier`.

mod gsi_applier;
mod spfresh_maintainer;
mod ttl_reaper;

pub use gsi_applier::GsiApplier;
pub use spfresh_maintainer::SpfreshMaintainer;
pub use ttl_reaper::TtlReaper;

use crate::engine::codec::corrupt;
use model::Result;

pub(super) fn decode_u64_meta(raw: Option<&[u8]>, label: &str) -> Result<u64> {
    match raw {
        Some(b) if b.len() == 8 => model::binary::read_u64_be(b),
        Some(_) => Err(corrupt(label)),
        None => Ok(0),
    }
}
