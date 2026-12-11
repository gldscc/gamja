//! Read-only in-container volume probes for `gamja up`.
//!
//! Invoked inside isolated `--network none --read-only --log-driver none` containers via
//! `gamja up --internal-probe <storage|controller|workload-pki> ...`. All private key material
//! stays strictly inside the probe process; stdout emits only bounded, non-secret JSON results.

use super::{
    pki_check::{PkiVerification, verify_committed_pki_dir, verify_controller_volume_dir},
    runner::VolumeInitState,
};
use contracts::controller::PeerRole;
use model::{Error, Result, binary::Magic};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    path::Path,
};
use volume::{
    PAGE_BYTES,
    block_container::{
        BlockSuperblock, RingLane, RingWalHeader, SlabSlotIndex, layout::SLAB_INDEX_SLOT_BYTES,
    },
    format::{DeviceHeader, ROOT_OFFSETS, Root},
};

/// Bounded non-secret JSON payload printed by `--internal-probe storage|controller`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum VolumeProbeReport {
    Empty,
    EmptyStorageStub,
    Initialized {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca_pin_hex: Option<String>,
    },
    PartialOrCorrupt {
        detail: String,
    },
}

impl VolumeProbeReport {
    pub(crate) fn from_state(state: VolumeInitState) -> Self {
        match state {
            VolumeInitState::Empty => Self::Empty,
            VolumeInitState::EmptyStorageStub => Self::EmptyStorageStub,
            VolumeInitState::Initialized { ca_pin } => Self::Initialized {
                ca_pin_hex: ca_pin.map(|p| model::hex::encode(&p)),
            },
            VolumeInitState::PartialOrCorrupt(detail) => Self::PartialOrCorrupt { detail },
        }
    }

    pub(crate) fn into_state(self) -> Result<VolumeInitState> {
        match self {
            Self::Empty => Ok(VolumeInitState::Empty),
            Self::EmptyStorageStub => Ok(VolumeInitState::EmptyStorageStub),
            Self::Initialized { ca_pin_hex } => {
                let ca_pin = match ca_pin_hex {
                    Some(hex) => Some(model::hex::decode_array::<32>(
                        &hex,
                        "volume probe returned invalid ca_pin_hex",
                    )?),
                    None => None,
                };
                Ok(VolumeInitState::Initialized { ca_pin })
            }
            Self::PartialOrCorrupt { detail } => Ok(VolumeInitState::PartialOrCorrupt(detail)),
        }
    }
}

/// Read-only verification of a Gamja storage volume directory (`pool.img`).
///
/// Verifies every durable initialization artifact without taking an exclusive flock, mutating
/// the image, or requiring `io_uring`:
/// 1. Superblock (dual-slot) decodes and `observed_len >= superblock.capacity`.
/// 2. Container layout is valid and Region 1 `SlabSlotIndex` decodes.
/// 3. Region 2 WAL lanes are formatted (`OverlayWal`/`MetaWal` `RingWalHeader`, plus
///    `ApprovalLane0`/`ApprovalLane1` delegated to `Magic::VolumeJournalLog` by `bind_to_shared`,
///    which runs only after `Pool::initialize_store_with_slab` commits `FORMAT_KEY`).
/// 4. Region 3 B-tree `DeviceHeader` and dual-slot `Root` decode with `app_root.is_some()`.
pub fn inspect_storage_dir(dir: &Path) -> Result<VolumeInitState> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    if names.is_empty() {
        return Ok(VolumeInitState::Empty);
    }

    let pool_path = dir.join("pool.img");
    let meta = match fs::symlink_metadata(&pool_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(VolumeInitState::PartialOrCorrupt(
                "storage volume is non-empty and missing pool.img".to_owned(),
            ));
        }
        Err(err) => return Err(err.into()),
    };
    if !meta.file_type().is_file() {
        return Ok(VolumeInitState::PartialOrCorrupt(
            "storage volume pool.img is not a regular file".to_owned(),
        ));
    }
    let observed_len = meta.len();
    if observed_len == 0 && names.len() == 1 && names[0] == "pool.img" {
        return Ok(VolumeInitState::EmptyStorageStub);
    }
    if observed_len < (2 * PAGE_BYTES) as u64 {
        return Ok(VolumeInitState::PartialOrCorrupt(format!(
            "pool.img is truncated ({observed_len} bytes < {})",
            2 * PAGE_BYTES
        )));
    }

    let mut file = File::open(&pool_path)?;
    let mut s0 = [0u8; PAGE_BYTES];
    let mut s1 = [0u8; PAGE_BYTES];
    read_exact_at(&mut file, 0, &mut s0)?;
    read_exact_at(&mut file, PAGE_BYTES as u64, &mut s1)?;
    let Some(sb) = [BlockSuperblock::decode(&s0), BlockSuperblock::decode(&s1)]
        .into_iter()
        .flatten()
        .max_by_key(|sb| sb.generation)
    else {
        return Ok(VolumeInitState::PartialOrCorrupt(
            "pool.img superblock failed validation".to_owned(),
        ));
    };

    if observed_len < sb.capacity {
        return Ok(VolumeInitState::PartialOrCorrupt(format!(
            "pool.img length ({observed_len} bytes) is smaller than declared capacity ({} bytes)",
            sb.capacity
        )));
    }

    let layout = match sb.layout() {
        Ok(l) => l,
        Err(err) => {
            return Ok(VolumeInitState::PartialOrCorrupt(format!(
                "pool.img container layout is invalid: {err}"
            )));
        }
    };

    // Verify Region 1 SlabSlotIndex (dual-slot).
    let slot_len = SLAB_INDEX_SLOT_BYTES as usize;
    let mut idx0 = vec![0u8; slot_len];
    let mut idx1 = vec![0u8; slot_len];
    read_exact_at(&mut file, layout.slab_index_region.offset, &mut idx0)?;
    read_exact_at(
        &mut file,
        layout.slab_index_region.offset + SLAB_INDEX_SLOT_BYTES,
        &mut idx1,
    )?;
    if SlabSlotIndex::decode(&idx0).is_err() && SlabSlotIndex::decode(&idx1).is_err() {
        return Ok(VolumeInitState::PartialOrCorrupt(
            "pool.img slab index region is not initialized".to_owned(),
        ));
    }

    // Verify Region 2 WAL lanes (OverlayWal & MetaWal formatted; ApprovalLane0 & ApprovalLane1
    // bound to shared approval journals by `Pool::bind_to_shared`).
    let mut page0 = [0u8; PAGE_BYTES];
    let mut page1 = [0u8; PAGE_BYTES];
    for lane in [RingLane::OverlayWal, RingLane::MetaWal] {
        let bounds = layout.lane_bounds(lane);
        read_exact_at(&mut file, bounds.offset, &mut page0)?;
        read_exact_at(&mut file, bounds.offset + PAGE_BYTES as u64, &mut page1)?;
        if RingWalHeader::decode(&page0).is_err() && RingWalHeader::decode(&page1).is_err() {
            return Ok(VolumeInitState::PartialOrCorrupt(format!(
                "pool.img WAL lane `{lane:?}` is not initialized"
            )));
        }
    }
    let journal_magic = Magic::VolumeJournalLog.as_bytes();
    for lane in [RingLane::ApprovalLane0, RingLane::ApprovalLane1] {
        let bounds = layout.lane_bounds(lane);
        read_exact_at(&mut file, bounds.offset, &mut page0)?;
        if &page0[..journal_magic.len()] != journal_magic {
            return Ok(VolumeInitState::PartialOrCorrupt(format!(
                "pool.img approval lane `{lane:?}` is not bound (incomplete pool initialization)"
            )));
        }
    }

    // Verify Region 3 B-tree DeviceHeader and committed application Root (`app_root.is_some()`).
    let btree_base = layout.btree_region.offset;
    read_exact_at(&mut file, btree_base, &mut page0)?;
    if let Err(err) = DeviceHeader::decode(&page0) {
        return Ok(VolumeInitState::PartialOrCorrupt(format!(
            "pool.img B-tree device header is not initialized: {err}"
        )));
    }
    read_exact_at(&mut file, btree_base + ROOT_OFFSETS[0], &mut page0)?;
    read_exact_at(&mut file, btree_base + ROOT_OFFSETS[1], &mut page1)?;
    let Some(root) = [Root::decode(&page0), Root::decode(&page1)]
        .into_iter()
        .flatten()
        .max_by_key(|r| r.generation)
    else {
        return Ok(VolumeInitState::PartialOrCorrupt(
            "pool.img B-tree root is not initialized".to_owned(),
        ));
    };
    if root.app_root.is_none() {
        return Ok(VolumeInitState::PartialOrCorrupt(
            "pool.img has no committed pool format/metadata root (interrupted initialization)"
                .to_owned(),
        ));
    }

    Ok(VolumeInitState::Initialized { ca_pin: None })
}

fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)?;
    Ok(())
}

/// Dispatch `gamja up --internal-probe <storage|controller|workload-pki> ...`.
pub(crate) fn run_internal_probe(args: &[OsString]) -> Result<()> {
    fn text(v: &OsString) -> Result<&str> {
        v.to_str()
            .ok_or_else(|| Error::InvalidArgument("internal probe argument must be UTF-8".into()))
    }
    match args {
        [kind, dir] if text(kind)? == "storage" => {
            let state = inspect_storage_dir(Path::new(dir))?;
            let report = VolumeProbeReport::from_state(state);
            println!(
                "{}",
                serde_json::to_string(&report).map_err(Error::backend)?
            );
            Ok(())
        }
        [kind, dir] if text(kind)? == "controller" => {
            let state = verify_controller_volume_dir(Path::new(dir))?;
            let report = VolumeProbeReport::from_state(state);
            println!(
                "{}",
                serde_json::to_string(&report).map_err(Error::backend)?
            );
            Ok(())
        }
        [kind, dir, ca_pin_hex, role_raw, node_id] if text(kind)? == "workload-pki" => {
            let ca_pin = model::hex::decode_array::<32>(
                text(ca_pin_hex)?,
                "invalid --internal-probe ca_pin_hex",
            )?;
            let role = PeerRole::parse(text(role_raw)?).ok_or_else(|| {
                Error::InvalidArgument("invalid --internal-probe peer role".into())
            })?;
            let result: PkiVerification =
                verify_committed_pki_dir(Path::new(dir), &ca_pin, role, text(node_id)?)?;
            println!(
                "{}",
                serde_json::to_string(&result).map_err(Error::backend)?
            );
            Ok(())
        }
        _ => Err(Error::InvalidArgument(
            "invalid --internal-probe arguments".into(),
        )),
    }
}
