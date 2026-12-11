//! Separately versioned durable cursor for one-time initial dirty-window backfill.

use super::{MAX_DOWNSAMPLE_WINDOWS_PER_TICK, parent_resolution};
use crate::telemetry_rollup::RollupResolution;
use model::{
    Error, Result,
    binary::{seal_blake3_frame, verify_blake3_frame},
};

/// Separately versioned durable cursor for the one-time initial dirty-window
/// backfill over existing v2 `1m` and `5m` rows. Covers both already-retired
/// stores (`rollup_retirement_v2 = Complete`) and partially retired stores
/// whose retirement cursor already passed surviving v2 rows before upgrade.
pub(in super::super) const DIRTY_BACKFILL_KEY: &[u8] = b"\x82ops/rollup_dirty_backfill_v1";
pub(super) const BACKFILL_COMPLETE_TAG: u8 = u8::MAX;

/// Upper bound on existing source rows scanned per tick by the initial
/// dirty-window backfill.
pub(in super::super) const MAX_BACKFILL_ROWS_PER_TICK: usize = MAX_DOWNSAMPLE_WINDOWS_PER_TICK;

#[derive(Debug, PartialEq, Eq)]
pub(in super::super) enum DirtyBackfill {
    Scan {
        resolution: RollupResolution,
        after: Option<Vec<u8>>,
    },
    Complete,
}

impl DirtyBackfill {
    pub(super) fn next_resolution(resolution: RollupResolution) -> Self {
        match resolution {
            RollupResolution::OneMinute => Self::Scan {
                resolution: RollupResolution::FiveMinutes,
                after: None,
            },
            RollupResolution::FiveMinutes | RollupResolution::OneHour => Self::Complete,
        }
    }

    pub(in super::super) fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        match self {
            Self::Scan { resolution, after } => {
                body.push(resolution.to_wire_tag());
                if let Some(key) = after {
                    body.extend_from_slice(key);
                }
            }
            Self::Complete => body.push(BACKFILL_COMPLETE_TAG),
        }
        seal_blake3_frame(&[], &body)
    }

    pub(in super::super) fn decode(bytes: &[u8]) -> Result<Self> {
        let body = verify_blake3_frame(bytes, &[], 1)?;
        let (tag, key) = body
            .split_first()
            .ok_or_else(|| Error::corruption("missing telemetry dirty backfill state"))?;
        if *tag == BACKFILL_COMPLETE_TAG && key.is_empty() {
            return Ok(Self::Complete);
        }
        let resolution = RollupResolution::from_wire_tag(*tag)?;
        if parent_resolution(resolution).is_none() {
            return Err(Error::corruption(
                "invalid telemetry dirty backfill resolution",
            ));
        }
        if key.len() > volume::tree::MAX_KEY_BYTES
            || (!key.is_empty() && !key.starts_with(resolution.prefix()))
        {
            return Err(Error::corruption("invalid telemetry dirty backfill cursor"));
        }
        Ok(Self::Scan {
            resolution,
            after: (!key.is_empty()).then(|| key.to_vec()),
        })
    }
}
