//! Durable write-ahead log (`*.overlay.wal`) for RPO=0 recovery of buffered delta overlays.

use std::{
    collections::BTreeMap,
    fs::File,
    path::{Path, PathBuf},
};

use super::delta_overlay::OverlayOp;
use crate::{
    Error, PAGE_BYTES, Result,
    device::{AlignedPage, IoFile, direct_io},
    tree,
};

const WAL_MAGIC: &[u8; 8] = b"GAMJAWAL";
const WAL_VERSION: u32 = 1;
const FRAME_MAGIC: &[u8; 4] = b"OWAL";
const FRAME_HEADER_BYTES: usize = 60;
const MAX_WAL_FRAME_BODY: usize = 64 * 1024 * 1024;

pub(super) type OverlayEntries = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

pub(super) struct OverlayWal {
    path: PathBuf,
    file: Option<IoFile>,
    group_id: [u8; 16],
    checkpoint_seq: u64,
    next_seq: u64,
    write_offset: u64,
    is_image: bool,
}

impl OverlayWal {
    fn wal_path(control_path: &Path) -> PathBuf {
        let mut os = control_path.as_os_str().to_os_string();
        os.push(".overlay.wal");
        PathBuf::from(os)
    }

    fn encode_header(group_id: [u8; 16], checkpoint_seq: u64) -> [u8; PAGE_BYTES] {
        let mut page = [0u8; PAGE_BYTES];
        page[..8].copy_from_slice(WAL_MAGIC);
        page[8..12].copy_from_slice(&WAL_VERSION.to_le_bytes());
        page[12..28].copy_from_slice(&group_id);
        page[28..36].copy_from_slice(&checkpoint_seq.to_le_bytes());
        let digest = blake3::hash(&page[..PAGE_BYTES - 32]);
        page[PAGE_BYTES - 32..].copy_from_slice(digest.as_bytes());
        page
    }

    fn decode_header(page: &[u8; PAGE_BYTES], expected_group_id: [u8; 16]) -> Result<u64> {
        if &page[..8] != WAL_MAGIC {
            return Err(Error::Corruption("invalid delta overlay WAL magic".into()));
        }
        let version = u32::from_le_bytes(page[8..12].try_into().unwrap());
        if version != WAL_VERSION {
            return Err(Error::Corruption(
                "unsupported delta overlay WAL version".into(),
            ));
        }
        let digest = blake3::hash(&page[..PAGE_BYTES - 32]);
        if digest.as_bytes() != &page[PAGE_BYTES - 32..] {
            return Err(Error::Corruption(
                "delta overlay WAL header checksum mismatch".into(),
            ));
        }
        if page[12..28] != expected_group_id {
            return Err(Error::Corruption(
                "delta overlay WAL group identity mismatch".into(),
            ));
        }
        let checkpoint_seq = u64::from_le_bytes(page[28..36].try_into().unwrap());
        if checkpoint_seq == 0 {
            return Err(Error::Corruption(
                "invalid delta overlay WAL checkpoint sequence".into(),
            ));
        }
        Ok(checkpoint_seq)
    }

    fn open_file(path: &Path, create: bool) -> Result<(IoFile, IoFile)> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir_io = IoFile::new(File::open(parent)?);
        let mut file = direct_io::open_journal_file(path, create, &dir_io)?;
        file.try_lock()
            .map_err(|e| Error::Conflict(format!("delta overlay WAL already locked: {e}")))?;
        file.mark_locked();
        Ok((file, dir_io))
    }

    pub(super) fn open_and_replay(
        control_path: &Path,
        is_image: bool,
        group_id: [u8; 16],
    ) -> Result<(Self, OverlayEntries)> {
        let path = Self::wal_path(control_path);
        let mut wal = Self {
            path: path.clone(),
            file: None,
            group_id,
            checkpoint_seq: 1,
            next_seq: 1,
            write_offset: PAGE_BYTES as u64,
            is_image,
        };
        if !is_image || !path.exists() {
            return Ok((wal, BTreeMap::new()));
        }
        let (file, dir_io) = Self::open_file(&path, false)?;
        let len = file.metadata()?.len();
        if len == 0 {
            // Interrupted creation before header write completed; initialize safely.
            let header = Self::encode_header(group_id, 1);
            file.set_len(PAGE_BYTES as u64)?;
            file.write_all_at(&header, 0)?;
            file.sync_all()?;
            dir_io.sync_all()?;
            wal.file = Some(file);
            return Ok((wal, BTreeMap::new()));
        }
        if len < PAGE_BYTES as u64 {
            return Err(Error::Corruption(
                "truncated delta overlay WAL header page".into(),
            ));
        }
        let mut header_page = AlignedPage::zeroed();
        file.read_exact_at(header_page.as_mut_slice(), 0)?;
        let checkpoint_seq = Self::decode_header(&header_page, group_id)?;
        wal.checkpoint_seq = checkpoint_seq;

        let mut recovered = BTreeMap::new();
        let mut offset = PAGE_BYTES as u64;
        let mut expected_seq = 1u64;
        let mut header_buf = [0u8; FRAME_HEADER_BYTES];
        while offset < len {
            if offset + FRAME_HEADER_BYTES as u64 > len {
                file.set_len(offset)?;
                file.sync_all()?;
                break;
            }
            file.read_exact_at(&mut header_buf, offset)?;
            if header_buf[0..4] == [0; 4] {
                if offset < len {
                    file.set_len(offset)?;
                    file.sync_all()?;
                }
                break;
            }
            if &header_buf[0..4] != FRAME_MAGIC {
                return Err(Error::Corruption(
                    "invalid delta overlay WAL frame magic".into(),
                ));
            }
            let frame_ckpt = u64::from_le_bytes(header_buf[4..12].try_into().unwrap());
            let frame_seq = u64::from_le_bytes(header_buf[12..20].try_into().unwrap());
            let op_count = u32::from_le_bytes(header_buf[20..24].try_into().unwrap()) as usize;
            let body_len = u32::from_le_bytes(header_buf[24..28].try_into().unwrap()) as usize;
            let expected_digest: [u8; 32] = header_buf[28..60].try_into().unwrap();
            if frame_ckpt < checkpoint_seq {
                // Interrupted checkpoint truncate after header advance.
                file.set_len(PAGE_BYTES as u64)?;
                file.sync_all()?;
                offset = PAGE_BYTES as u64;
                break;
            }
            if frame_ckpt != checkpoint_seq {
                return Err(Error::Corruption(
                    "delta overlay WAL checkpoint epoch mismatch".into(),
                ));
            }
            if frame_seq != expected_seq {
                return Err(Error::Corruption(
                    "delta overlay WAL sequence mismatch".into(),
                ));
            }
            if body_len > MAX_WAL_FRAME_BODY {
                return Err(Error::Corruption(
                    "delta overlay WAL frame exceeds size limit".into(),
                ));
            }
            let frame_end = offset + FRAME_HEADER_BYTES as u64 + body_len as u64;
            if frame_end > len {
                // Torn un-acknowledged trailing frame: truncate cleanly to last valid frame.
                file.set_len(offset)?;
                file.sync_all()?;
                break;
            }
            let mut body = vec![0u8; body_len];
            file.read_exact_at(&mut body, offset + FRAME_HEADER_BYTES as u64)?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(&header_buf[0..28]);
            hasher.update(&body);
            if hasher.finalize().as_bytes() != &expected_digest {
                return Err(Error::Corruption(
                    "delta overlay WAL frame checksum mismatch".into(),
                ));
            }
            decode_wal_ops(&body, op_count, &mut recovered)?;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("overlay WAL sequence overflow".into()))?;
            let padded = (FRAME_HEADER_BYTES + body_len).next_multiple_of(PAGE_BYTES);
            offset = offset
                .checked_add(padded as u64)
                .ok_or_else(|| Error::ResourceExhausted("overlay WAL offset overflow".into()))?;
        }
        wal.next_seq = expected_seq;
        wal.write_offset = offset;
        wal.file = Some(file);
        Ok((wal, recovered))
    }

    fn ensure_open(&mut self) -> Result<&IoFile> {
        if self.file.is_none() {
            if !self.is_image {
                return Err(Error::InvalidArgument(
                    "delta overlay WAL requires a file-backed image Store",
                ));
            }
            let create = !self.path.exists();
            let (file, dir_io) = Self::open_file(&self.path, create)?;
            let header = Self::encode_header(self.group_id, self.checkpoint_seq);
            file.set_len(PAGE_BYTES as u64)?;
            file.write_all_at(&header, 0)?;
            file.sync_all()?;
            if create {
                dir_io.sync_all()?;
            }
            self.write_offset = PAGE_BYTES as u64;
            self.next_seq = 1;
            self.file = Some(file);
        }
        Ok(self.file.as_ref().expect("WAL file opened"))
    }

    pub(super) fn append_batch(&mut self, ops: &[OverlayOp<'_>]) -> Result<()> {
        let mut body = Vec::new();
        for &op in ops {
            match op {
                OverlayOp::Put(key, value) => {
                    body.push(1);
                    body.extend_from_slice(&(key.len() as u32).to_le_bytes());
                    body.extend_from_slice(key);
                    body.extend_from_slice(&(value.len() as u32).to_le_bytes());
                    body.extend_from_slice(value);
                }
                OverlayOp::Delete(key) => {
                    body.push(0);
                    body.extend_from_slice(&(key.len() as u32).to_le_bytes());
                    body.extend_from_slice(key);
                }
            }
        }
        if body.len() > MAX_WAL_FRAME_BODY {
            return Err(Error::InvalidArgument(
                "delta overlay WAL batch exceeds frame limit",
            ));
        }
        let op_count = u32::try_from(ops.len())
            .map_err(|_| Error::InvalidArgument("overlay batch op count overflow"))?;
        let body_len = u32::try_from(body.len())
            .map_err(|_| Error::InvalidArgument("overlay batch byte length overflow"))?;
        let padded_len = (FRAME_HEADER_BYTES + body.len()).next_multiple_of(PAGE_BYTES);
        let mut frame = vec![0u8; padded_len];
        frame[0..4].copy_from_slice(FRAME_MAGIC);
        frame[4..12].copy_from_slice(&self.checkpoint_seq.to_le_bytes());
        frame[12..20].copy_from_slice(&self.next_seq.to_le_bytes());
        frame[20..24].copy_from_slice(&op_count.to_le_bytes());
        frame[24..28].copy_from_slice(&body_len.to_le_bytes());
        frame[FRAME_HEADER_BYTES..FRAME_HEADER_BYTES + body.len()].copy_from_slice(&body);
        let mut hasher = blake3::Hasher::new();
        hasher.update(&frame[0..28]);
        hasher.update(&body);
        frame[28..60].copy_from_slice(hasher.finalize().as_bytes());

        let write_offset = self.write_offset;
        let file = self.ensure_open()?;
        file.write_all_at(&frame, write_offset)?;
        file.sync_data()?;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("overlay WAL sequence overflow".into()))?;
        self.write_offset = write_offset
            .checked_add(padded_len as u64)
            .ok_or_else(|| Error::ResourceExhausted("overlay WAL offset overflow".into()))?;
        Ok(())
    }

    pub(super) fn checkpoint(&mut self) -> Result<()> {
        let Some(file) = self.file.as_ref() else {
            return Ok(());
        };
        let next_ckpt = self
            .checkpoint_seq
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("overlay WAL checkpoint overflow".into()))?;
        let header = Self::encode_header(self.group_id, next_ckpt);
        file.write_all_at(&header, 0)?;
        file.sync_all()?;
        file.set_len(PAGE_BYTES as u64)?;
        file.sync_all()?;
        self.checkpoint_seq = next_ckpt;
        self.next_seq = 1;
        self.write_offset = PAGE_BYTES as u64;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

fn decode_wal_ops(
    body: &[u8],
    op_count: usize,
    out: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<()> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, len: usize| -> Result<&[u8]> {
        let end = pos
            .checked_add(len)
            .ok_or_else(|| Error::Corruption("overlay WAL offset overflow".into()))?;
        let slice = body
            .get(*pos..end)
            .ok_or_else(|| Error::Corruption("truncated overlay WAL record".into()))?;
        *pos = end;
        Ok(slice)
    };
    for _ in 0..op_count {
        let kind = take(&mut pos, 1)?[0];
        let key_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        if key_len > tree::MAX_KEY_BYTES {
            return Err(Error::Corruption("overlay WAL key exceeds limit".into()));
        }
        let key = take(&mut pos, key_len)?.to_vec();
        let value = match kind {
            0 => None,
            1 => {
                let val_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
                if val_len > tree::MAX_VALUE_BYTES {
                    return Err(Error::Corruption("overlay WAL value exceeds limit".into()));
                }
                Some(take(&mut pos, val_len)?.to_vec())
            }
            _ => return Err(Error::Corruption("invalid overlay WAL op tag".into())),
        };
        out.insert(key, value);
    }
    if pos != body.len() {
        return Err(Error::Corruption(
            "trailing bytes in overlay WAL frame".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Limits, Store, device::Group};
    use std::fs;

    #[test]
    fn wal_torn_tail_recovery_and_corruption_detection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("wal-unit.img");
        let store = Store::new(Group::create_image(&path, 32 << 20)?, Limits::default())?;
        store.apply_overlay_batch(&[OverlayOp::Put(b"k1", b"v1"), OverlayOp::Put(b"k2", b"v2")])?;
        store.put_overlay(b"k3", b"v3")?;
        let wal_path = store.overlay_wal_path()?;
        drop(store);

        // Append a torn trailing frame without finishing its body -> recovery must truncate cleanly
        // and preserve all acknowledged writes (`k1`, `k2`, `k3`).
        let original_len = fs::metadata(&wal_path)?.len();
        {
            use std::io::Write;
            let mut file = fs::OpenOptions::new().append(true).open(&wal_path)?;
            let mut torn_hdr = [0u8; FRAME_HEADER_BYTES];
            torn_hdr[0..4].copy_from_slice(FRAME_MAGIC);
            torn_hdr[4..12].copy_from_slice(&1u64.to_le_bytes());
            torn_hdr[12..20].copy_from_slice(&3u64.to_le_bytes());
            torn_hdr[20..24].copy_from_slice(&1u32.to_le_bytes());
            torn_hdr[24..28].copy_from_slice(&200u32.to_le_bytes());
            file.write_all(&torn_hdr)?;
            file.write_all(&[0xAA; 16])?;
            file.sync_all()?;
        }
        assert!(fs::metadata(&wal_path)?.len() > original_len);

        let reopened = Store::open(std::slice::from_ref(&path), Limits::default())?;
        assert_eq!(reopened.get(b"k1")?.unwrap().as_slice(), b"v1");
        assert_eq!(reopened.get(b"k2")?.unwrap().as_slice(), b"v2");
        assert_eq!(reopened.get(b"k3")?.unwrap().as_slice(), b"v3");
        assert_eq!(fs::metadata(&wal_path)?.len(), original_len);
        drop(reopened);

        // Corrupting a checksum-protected byte in an acknowledged WAL frame must fail closed.
        {
            use std::os::unix::fs::FileExt;
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&wal_path)?;
            let mut byte = [0u8];
            file.read_exact_at(&mut byte, PAGE_BYTES as u64 + FRAME_HEADER_BYTES as u64)?;
            byte[0] ^= 0xFF;
            file.write_all_at(&byte, PAGE_BYTES as u64 + FRAME_HEADER_BYTES as u64)?;
            file.sync_all()?;
        }
        assert!(matches!(
            Store::open(std::slice::from_ref(&path), Limits::default()),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
