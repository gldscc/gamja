use super::{Identity, IoFile, JournalPhase, PAGE_BYTES, Record, Result, corrupt, frames};
use std::{io, path::Path};

pub(super) const COMPACT_BYTES: usize = 512;
pub(super) const COMPACT_START: u64 = (PAGE_BYTES - COMPACT_BYTES) as u64;

pub(super) enum ProofIo {
    Full,
    Compact { direct: Option<IoFile> },
}

impl ProofIo {
    pub(super) fn supports_compact(file: &IoFile) -> bool {
        rustix::fs::fstatvfs(&**file).is_ok_and(|fs| fs.f_frsize == PAGE_BYTES as u64)
    }

    pub(super) fn compact(path: &Path, file: &IoFile) -> Self {
        Self::Compact {
            #[cfg(target_os = "linux")]
            direct: open_direct(path, file),
            #[cfg(not(target_os = "linux"))]
            direct: {
                let _ = (path, file);
                None
            },
        }
    }

    pub(super) fn mutation_limit(&self) -> usize {
        match self {
            Self::Full => Record::mutation_limit(PAGE_BYTES),
            Self::Compact { .. } => Record::mutation_limit(COMPACT_BYTES),
        }
    }

    pub(super) fn publish(
        &self,
        file: &IoFile,
        at: u64,
        record: &Record,
        next: Option<&[u8; PAGE_BYTES]>,
        reused_slot: bool,
    ) -> io::Result<()> {
        let phase = if next.is_some() {
            JournalPhase::ProofAndPayload
        } else {
            JournalPhase::Proof
        };
        match self {
            Self::Full => {
                let proof = record.encode();
                let pages = [proof.as_slice(); 2]
                    .into_iter()
                    .chain(next.map(|page| page.as_slice()));
                file.observe_journal_phase(phase, || frames::write_durable(file, at, pages))
            }
            Self::Compact { direct } => {
                debug_assert!(next.is_none());
                let copy = record.encode_sized::<COMPACT_BYTES>();
                let proof = AlignedProof([copy; 2]);
                // First writes can allocate extents. Direct I/O is reserved
                // for slots whose proof sectors were written in an earlier cycle.
                let file = if reused_slot {
                    direct.as_ref().unwrap_or(file)
                } else {
                    file
                };
                // Adjacent sectors straddle distinct 4 KiB failure domains.
                file.observe_journal_phase(phase, || {
                    frames::write_durable(
                        file,
                        at + COMPACT_START,
                        std::iter::once(proof.0.as_flattened()),
                    )
                })
            }
        }
    }

    pub(super) fn read(
        &self,
        file: &IoFile,
        at: u64,
        identity: Identity,
        owner: u64,
        minimum: u64,
    ) -> Result<Option<Record>> {
        match self {
            Self::Full => {
                let mut copies = [[0; PAGE_BYTES]; 2];
                file.read_exact_at(copies.as_flattened_mut(), at)?;
                decode(&copies[0], &copies[1], identity, owner, minimum)
            }
            Self::Compact { .. } => {
                let mut copies = [[0; COMPACT_BYTES]; 2];
                let at = at + COMPACT_START;
                if file.read_exact_at(copies.as_flattened_mut(), at).is_ok() {
                    return decode(&copies[0], &copies[1], identity, owner, minimum);
                }
                let [a, b] = &mut copies;
                let first = file.read_exact_at(a, at);
                let second = file.read_exact_at(b, at + COMPACT_BYTES as u64);
                match (first, second) {
                    (Ok(()), Ok(())) => decode(a, b, identity, owner, minimum),
                    (Err(error), Ok(())) => recover_one(b, error, identity, owner, minimum),
                    (Ok(()), Err(error)) => recover_one(a, error, identity, owner, minimum),
                    (Err(error), Err(_)) => Err(error.into()),
                }
            }
        }
    }
}

fn recover_one(
    copy: &[u8],
    error: io::Error,
    identity: Identity,
    owner: u64,
    minimum: u64,
) -> Result<Option<Record>> {
    match Record::decode_sized(copy, identity, owner)? {
        Some(record) if record.sequence() > minimum => Ok(Some(record)),
        _ => Err(error.into()),
    }
}

fn decode(
    a: &[u8],
    b: &[u8],
    identity: Identity,
    owner: u64,
    minimum: u64,
) -> Result<Option<Record>> {
    let first = Record::decode_sized(a, identity, owner)?;
    let second = if first.is_some() && a == b {
        None
    } else {
        Record::decode_sized(b, identity, owner)?
    };
    if first.is_none()
        && second.is_none()
        && a.iter().any(|&byte| byte != 0)
        && b.iter().any(|&byte| byte != 0)
    {
        return Err(corrupt("both journal approval copies are invalid"));
    }
    let first = first.filter(|record| record.sequence() > minimum);
    let second = second.filter(|record| record.sequence() > minimum);
    if first
        .as_ref()
        .zip(second.as_ref())
        .is_some_and(|(a, b)| a != b)
    {
        return Err(corrupt("conflicting journal approval copies"));
    }
    Ok(first.or(second))
}

#[repr(align(4096))]
struct AlignedProof([[u8; COMPACT_BYTES]; 2]);

#[cfg(target_os = "linux")]
fn open_direct(path: &Path, file: &IoFile) -> Option<IoFile> {
    use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags, open, statx};
    use std::{fs::File, os::unix::fs::MetadataExt};

    let geometry = statx(&**file, "", AtFlags::EMPTY_PATH, StatxFlags::DIOALIGN).ok()?;
    if geometry.stx_mask & StatxFlags::DIOALIGN.bits() == 0
        || geometry.stx_dio_mem_align == 0
        || !PAGE_BYTES.is_multiple_of(geometry.stx_dio_mem_align as usize)
        || geometry.stx_dio_offset_align == 0
        || !COMPACT_BYTES.is_multiple_of(geometry.stx_dio_offset_align as usize)
    {
        return None;
    }
    let direct = File::from(
        open(
            path,
            OFlags::RDWR | OFlags::DIRECT | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?,
    );
    let expected = file.metadata().ok()?;
    let actual = direct.metadata().ok()?;
    if (expected.dev(), expected.ino()) != (actual.dev(), actual.ino()) {
        return None;
    }
    IoFile::from_directory(direct, file).ok()
}
