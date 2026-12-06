//! Durable write-ahead log (`*.overlay.wal`) for RPO=0 recovery of buffered delta overlays.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{IoSlice, Seek, SeekFrom},
    path::{Path, PathBuf},
};

use model::binary::{
    ByteCursor, Magic, checked_u32_len,
    frame::{self, FrameScanStep, TailPolicy},
    read_bytes, read_u32_le, read_u64_le,
};
use model::crypto::ct_eq;

use super::delta_overlay::KvOp;
use crate::{
    Error, PAGE_BYTES, Result,
    device::{AlignedBuf, AlignedPage, IoFile, direct_io},
    tree,
};

const WAL_MAGIC: &[u8; 8] = &Magic::VolumeOverlayWal.as_8();
const WAL_VERSION: u32 = 1;
const FRAME_MAGIC: &[u8; 4] = &Magic::VolumeOverlayWalFrame.as_4();
const FRAME_HEADER_BYTES: usize = 60;
pub(super) const MAX_WAL_FRAME_BODY: usize = 64 * 1024 * 1024;
const RETAINED_BUF_LIMIT: usize = 256 * 1024;
pub(crate) const RETAINED_WAL_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub(super) fn wal_op_bytes(op: KvOp<'_>) -> Option<usize> {
    match op {
        KvOp::Put(key, value) => 1usize
            .checked_add(4)?
            .checked_add(key.len())?
            .checked_add(4)?
            .checked_add(value.len()),
        KvOp::Delete(key) => 1usize.checked_add(4)?.checked_add(key.len()),
    }
}

#[cfg(test)]
static WAL_SYNCS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(crate) fn wal_sync_count() -> usize {
    WAL_SYNCS.load(std::sync::atomic::Ordering::Relaxed)
}

pub(super) type OverlayEntries = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

pub(super) struct OverlayWal {
    path: Option<PathBuf>,
    file: Option<IoFile>,
    group_id: [u8; 16],
    checkpoint_seq: u64,
    next_seq: u64,
    write_offset: u64,
    file_len: u64,
    frame_buf: Option<AlignedBuf>,
    #[cfg(test)]
    fail_next_checkpoint: bool,
    #[cfg(test)]
    syncs: usize,
}

impl OverlayWal {
    fn resolve_wal_path(
        control_path: &Path,
        is_image: bool,
        group_id: [u8; 16],
        wal_dir: Option<&Path>,
    ) -> Result<Option<PathBuf>> {
        if is_image {
            let mut os = control_path.as_os_str().to_os_string();
            os.push(".overlay.wal");
            return Ok(Some(PathBuf::from(os)));
        }
        if let Some(dir) = wal_dir {
            model::fs::private_dir(dir)?;
            return Ok(Some(
                dir.join(format!("{}.overlay.wal", model::hex::encode(&group_id))),
            ));
        }
        Ok(None)
    }

    pub(super) fn is_enabled(&self) -> bool {
        self.path.is_some()
    }

    fn encode_header(group_id: [u8; 16], checkpoint_seq: u64) -> AlignedPage {
        let mut page = AlignedPage::zeroed();
        page.0[..8].copy_from_slice(WAL_MAGIC);
        page.0[8..12].copy_from_slice(&WAL_VERSION.to_le_bytes());
        page.0[12..28].copy_from_slice(&group_id);
        page.0[28..36].copy_from_slice(&checkpoint_seq.to_le_bytes());
        let digest = blake3::hash(&page.0[..PAGE_BYTES - 32]);
        page.0[PAGE_BYTES - 32..].copy_from_slice(digest.as_bytes());
        page
    }

    fn decode_header(page: &[u8; PAGE_BYTES], expected_group_id: [u8; 16]) -> Result<u64> {
        if &page[..8] != WAL_MAGIC {
            return Err(Error::Corruption("invalid delta overlay WAL magic".into()));
        }
        let version = read_u32_le(&page[8..12])?;
        if version != WAL_VERSION {
            return Err(Error::Corruption(
                "unsupported delta overlay WAL version".into(),
            ));
        }
        let digest = blake3::hash(&page[..PAGE_BYTES - 32]);
        if !ct_eq(digest.as_bytes(), &page[PAGE_BYTES - 32..]) {
            return Err(Error::Corruption(
                "delta overlay WAL header checksum mismatch".into(),
            ));
        }
        if page[12..28] != expected_group_id {
            return Err(Error::Corruption(
                "delta overlay WAL group identity mismatch".into(),
            ));
        }
        let checkpoint_seq = read_u64_le(&page[28..36])?;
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
        file.try_lock().map_err(|e| {
            Error::Conflict(format!("delta overlay WAL already locked: {e}").into())
        })?;
        file.mark_locked();
        Ok((file, dir_io))
    }

    pub(super) fn open_and_replay(
        control_path: &Path,
        is_image: bool,
        group_id: [u8; 16],
        wal_dir: Option<&Path>,
    ) -> Result<(Self, OverlayEntries)> {
        let path = Self::resolve_wal_path(control_path, is_image, group_id, wal_dir)?;
        let mut wal = Self {
            path,
            file: None,
            group_id,
            checkpoint_seq: 1,
            next_seq: 1,
            write_offset: PAGE_BYTES as u64,
            file_len: 0,
            frame_buf: None,
            #[cfg(test)]
            fail_next_checkpoint: false,
            #[cfg(test)]
            syncs: 0,
        };
        let recovered = wal.replay_existing()?;
        Ok((wal, recovered))
    }

    pub(super) fn attach_wal_dir(
        &mut self,
        control_path: &Path,
        is_image: bool,
        wal_dir: &Path,
    ) -> Result<OverlayEntries> {
        if self.path.is_some() {
            return Ok(BTreeMap::new());
        }
        self.path = Self::resolve_wal_path(control_path, is_image, self.group_id, Some(wal_dir))?;
        self.replay_existing()
    }

    fn replay_existing(&mut self) -> Result<OverlayEntries> {
        let Some(path) = self.path.as_ref() else {
            return Ok(BTreeMap::new());
        };
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let (file, dir_io) = Self::open_file(path, false)?;
        let mut len = file.metadata()?.len();
        if len == 0 {
            let header = Self::encode_header(self.group_id, 1);
            file.set_len(PAGE_BYTES as u64)?;
            file.write_all_at(header.as_slice(), 0)?;
            file.sync_data()?;
            dir_io.sync_all()?;
            self.file_len = PAGE_BYTES as u64;
            self.file = Some(file);
            return Ok(BTreeMap::new());
        }
        if len < PAGE_BYTES as u64 {
            return Err(Error::Corruption(
                "truncated delta overlay WAL header page".into(),
            ));
        }
        let mut header_page = AlignedPage::zeroed();
        file.read_exact_at(header_page.as_mut_slice(), 0)?;
        let checkpoint_seq = Self::decode_header(&header_page, self.group_id)?;
        self.checkpoint_seq = checkpoint_seq;

        let mut recovered = BTreeMap::new();
        let mut offset = PAGE_BYTES as u64;
        let mut expected_seq = 1u64;
        let mut body = Vec::new();
        while offset < len {
            match scan_next_wal_frame(&file, offset, len, checkpoint_seq, expected_seq, &mut body)?
            {
                FrameScanStep::TruncateTail { offset: trunc_at } => {
                    if trunc_at < len {
                        let mut probe = [0u8; 4];
                        let is_zero_sentinel = trunc_at + 4 <= len
                            && file.read_exact_at(&mut probe, trunc_at).is_ok()
                            && probe == [0; 4];
                        if !is_zero_sentinel || len > RETAINED_WAL_FILE_BYTES {
                            let target = if is_zero_sentinel {
                                RETAINED_WAL_FILE_BYTES.max(trunc_at)
                            } else {
                                trunc_at
                            };
                            if target < len {
                                file.set_len(target)?;
                                file.sync_data()?;
                                len = target;
                            }
                        }
                    }
                    offset = trunc_at;
                    break;
                }
                FrameScanStep::Frame {
                    header: op_count,
                    next_offset,
                    ..
                } => {
                    decode_wal_ops(&body, op_count, &mut recovered)?;
                    expected_seq = expected_seq.checked_add(1).ok_or_else(|| {
                        Error::ResourceExhausted("overlay WAL sequence overflow".into())
                    })?;
                    offset = next_offset;
                }
            }
        }
        self.next_seq = expected_seq;
        self.write_offset = offset;
        self.file_len = len;
        self.file = Some(file);
        Ok(recovered)
    }

    fn ensure_open(&mut self) -> Result<()> {
        if self.file.is_some() {
            return Ok(());
        }
        let path = self.path.as_ref().ok_or_else(|| {
            Error::InvalidArgument(
                "delta overlay WAL requires an image Store or sidecar wal_dir".into(),
            )
        })?;
        let create = !path.exists();
        let (file, dir_io) = Self::open_file(path, create)?;
        let header = Self::encode_header(self.group_id, self.checkpoint_seq);
        file.set_len(PAGE_BYTES as u64)?;
        file.write_all_at(header.as_slice(), 0)?;
        file.sync_data()?;
        if create {
            dir_io.sync_all()?;
        }
        self.write_offset = PAGE_BYTES as u64;
        self.file_len = PAGE_BYTES as u64;
        self.next_seq = 1;
        self.file = Some(file);
        Ok(())
    }

    fn checkout_frame_buf(&mut self, padded_len: usize) -> Result<&mut AlignedBuf> {
        let needs_alloc = self
            .frame_buf
            .as_ref()
            .is_none_or(|buf| buf.capacity() < padded_len);
        if needs_alloc {
            let cap = padded_len.next_multiple_of(PAGE_BYTES);
            self.frame_buf = Some(AlignedBuf::new_zeroed(cap, None)?);
        }
        let buf = self
            .frame_buf
            .as_mut()
            .ok_or_else(|| Error::Corruption("missing overlay WAL frame buffer".into()))?;
        buf.set_len(padded_len)?;
        Ok(buf)
    }

    pub(super) fn append_batch(&mut self, ops: &[KvOp<'_>]) -> Result<()> {
        let mut body_len = 0usize;
        for &op in ops {
            let op_bytes = wal_op_bytes(op).ok_or_else(|| {
                Error::InvalidArgument("delta overlay WAL batch exceeds frame limit".into())
            })?;
            body_len = body_len
                .checked_add(op_bytes)
                .ok_or(Error::InvalidArgument(
                    "delta overlay WAL batch exceeds frame limit".into(),
                ))?;
        }
        self.append_batch_iter(ops.iter().copied(), ops.len(), body_len)
    }

    pub(super) fn append_batch_iter<'a, I>(
        &mut self,
        ops: I,
        op_len: usize,
        body_len: usize,
    ) -> Result<()>
    where
        I: IntoIterator<Item = KvOp<'a>>,
    {
        if body_len > MAX_WAL_FRAME_BODY {
            return Err(Error::InvalidArgument(
                "delta overlay WAL batch exceeds frame limit".into(),
            ));
        }
        let op_count = u32::try_from(op_len)
            .map_err(|_| Error::InvalidArgument("overlay batch op count overflow".into()))?;
        let body_len_u32 = u32::try_from(body_len)
            .map_err(|_| Error::InvalidArgument("overlay batch byte length overflow".into()))?;
        let padded_len = (FRAME_HEADER_BYTES + body_len).next_multiple_of(PAGE_BYTES);

        self.ensure_open()?;
        let checkpoint_seq = self.checkpoint_seq;
        let seq = self.next_seq;
        let write_offset = self.write_offset;
        let next_seq = seq
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("overlay WAL sequence overflow".into()))?;
        let next_offset = write_offset
            .checked_add(padded_len as u64)
            .ok_or_else(|| Error::ResourceExhausted("overlay WAL offset overflow".into()))?;
        let need_trailing_sentinel = next_offset < self.file_len;
        let write_len = if need_trailing_sentinel {
            padded_len
                .checked_add(PAGE_BYTES)
                .ok_or_else(|| Error::ResourceExhausted("overlay WAL sentinel overflow".into()))?
        } else {
            padded_len
        };

        {
            let frame = self.checkout_frame_buf(write_len)?;
            frame[0..4].copy_from_slice(FRAME_MAGIC);
            frame[4..12].copy_from_slice(&checkpoint_seq.to_le_bytes());
            frame[12..20].copy_from_slice(&seq.to_le_bytes());
            frame[20..24].copy_from_slice(&op_count.to_le_bytes());
            frame[24..28].copy_from_slice(&body_len_u32.to_le_bytes());

            let mut pos = FRAME_HEADER_BYTES;
            for op in ops {
                match op {
                    KvOp::Put(key, value) => {
                        let key_len = checked_u32_len(key.len(), "overlay_wal_key")?;
                        let val_len = checked_u32_len(value.len(), "overlay_wal_value")?;
                        frame[pos] = 1;
                        pos += 1;
                        frame[pos..pos + 4].copy_from_slice(&key_len.to_le_bytes());
                        pos += 4;
                        frame[pos..pos + key.len()].copy_from_slice(key);
                        pos += key.len();
                        frame[pos..pos + 4].copy_from_slice(&val_len.to_le_bytes());
                        pos += 4;
                        frame[pos..pos + value.len()].copy_from_slice(value);
                        pos += value.len();
                    }
                    KvOp::Delete(key) => {
                        let key_len = checked_u32_len(key.len(), "overlay_wal_key")?;
                        frame[pos] = 0;
                        pos += 1;
                        frame[pos..pos + 4].copy_from_slice(&key_len.to_le_bytes());
                        pos += 4;
                        frame[pos..pos + key.len()].copy_from_slice(key);
                        pos += key.len();
                    }
                }
            }
            debug_assert_eq!(pos, FRAME_HEADER_BYTES + body_len);
            frame[pos..write_len].fill(0);

            let checksum = frame::checksum(&frame[0..28], &frame[FRAME_HEADER_BYTES..pos]);
            frame[28..60].copy_from_slice(&checksum);
        }

        let file = self
            .file
            .as_ref()
            .ok_or_else(|| Error::Corruption("missing overlay WAL file".into()))?;
        let frame = self
            .frame_buf
            .as_ref()
            .ok_or_else(|| Error::Corruption("missing overlay WAL frame buffer".into()))?;
        file.write_all_at(&frame.as_slice()[..write_len], write_offset)?;
        #[cfg(test)]
        WAL_SYNCS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        file.sync_data()?;
        #[cfg(test)]
        {
            self.syncs += 1;
        }
        self.next_seq = next_seq;
        self.write_offset = next_offset;
        self.file_len = self.file_len.max(write_offset + write_len as u64);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn inject_next_checkpoint_failure(&mut self) {
        self.fail_next_checkpoint = true;
    }

    #[cfg(test)]
    pub(super) fn syncs(&self) -> usize {
        self.syncs
    }

    pub(super) fn checkpoint(&mut self) -> Result<()> {
        #[cfg(test)]
        if std::mem::take(&mut self.fail_next_checkpoint) {
            return Err(Error::Io(std::io::Error::other(
                "injected overlay WAL checkpoint failure",
            )));
        }
        if self
            .frame_buf
            .as_ref()
            .is_some_and(|buf| buf.capacity() > RETAINED_BUF_LIMIT)
        {
            self.frame_buf = None;
        }
        let Some(file) = self.file.as_ref() else {
            return Ok(());
        };
        let next_ckpt = self
            .checkpoint_seq
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("overlay WAL checkpoint overflow".into()))?;
        let header = Self::encode_header(self.group_id, next_ckpt);
        let zero_sentinel = AlignedPage::zeroed();
        (&**file).seek(SeekFrom::Start(0))?;
        let mut slices = [
            IoSlice::new(header.as_slice()),
            IoSlice::new(zero_sentinel.as_slice()),
        ];
        model::fs::write_all_vectored(&mut &**file, &mut slices)?;
        self.file_len = self.file_len.max((2 * PAGE_BYTES) as u64);
        if self.file_len > RETAINED_WAL_FILE_BYTES {
            file.set_len(RETAINED_WAL_FILE_BYTES)?;
            self.file_len = RETAINED_WAL_FILE_BYTES;
        }
        file.sync_data()?;
        self.checkpoint_seq = next_ckpt;
        self.next_seq = 1;
        self.write_offset = PAGE_BYTES as u64;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }
}

fn scan_next_wal_frame(
    file: &IoFile,
    offset: u64,
    len: u64,
    checkpoint_seq: u64,
    expected_seq: u64,
    body: &mut Vec<u8>,
) -> Result<FrameScanStep<usize>> {
    if offset + FRAME_HEADER_BYTES as u64 > len {
        return frame::on_tail(
            TailPolicy::Truncate,
            offset,
            "truncated delta overlay WAL frame header",
        );
    }
    let mut header_buf = [0u8; FRAME_HEADER_BYTES];
    file.read_exact_at(&mut header_buf, offset)?;
    if header_buf[0..4] == [0; 4] {
        return frame::on_tail(
            TailPolicy::Truncate,
            offset,
            "zeroed delta overlay WAL tail",
        );
    }
    if &header_buf[0..4] != FRAME_MAGIC {
        return Err(Error::Corruption(
            "invalid delta overlay WAL frame magic".into(),
        ));
    }
    let frame_ckpt = read_u64_le(&header_buf[4..12])?;
    let frame_seq = read_u64_le(&header_buf[12..20])?;
    let op_count = read_u32_le(&header_buf[20..24])? as usize;
    let body_len = read_u32_le(&header_buf[24..28])? as usize;
    let expected_digest: [u8; 32] = read_bytes(&header_buf[28..60])?;
    if frame_ckpt < checkpoint_seq {
        // Interrupted checkpoint truncate after header advance.
        return frame::on_tail(
            TailPolicy::Truncate,
            PAGE_BYTES as u64,
            "interrupted delta overlay WAL checkpoint",
        );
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
    let body_offset = offset + FRAME_HEADER_BYTES as u64;
    let frame_end = body_offset + body_len as u64;
    if frame_end > len {
        // Torn un-acknowledged trailing frame: truncate cleanly to last valid frame.
        return frame::on_tail(
            TailPolicy::Truncate,
            offset,
            "truncated delta overlay WAL frame body",
        );
    }
    body.resize(body_len, 0);
    file.read_exact_at(body, body_offset)?;
    if !frame::verify(&header_buf[0..28], body, &expected_digest) {
        return frame::on_tail(
            TailPolicy::Strict,
            offset,
            "delta overlay WAL frame checksum mismatch",
        );
    }
    let padded = (FRAME_HEADER_BYTES + body_len).next_multiple_of(PAGE_BYTES);
    let next_offset = offset
        .checked_add(padded as u64)
        .ok_or_else(|| Error::ResourceExhausted("overlay WAL offset overflow".into()))?;
    Ok(FrameScanStep::Frame {
        header: op_count,
        body_offset,
        body_len,
        next_offset,
    })
}

fn decode_wal_ops(
    body: &[u8],
    op_count: usize,
    out: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<()> {
    let mut cursor = ByteCursor::new(body);
    for _ in 0..op_count {
        let kind = cursor.read_u8()?;
        let key_len = cursor.read_u32_le()? as usize;
        if key_len > tree::MAX_KEY_BYTES {
            return Err(Error::Corruption("overlay WAL key exceeds limit".into()));
        }
        let key = cursor.read_slice(key_len)?.to_vec();
        let value = match kind {
            0 => None,
            1 => {
                let val_len = cursor.read_u32_le()? as usize;
                if val_len > tree::MAX_VALUE_BYTES {
                    return Err(Error::Corruption("overlay WAL value exceeds limit".into()));
                }
                Some(cursor.read_slice(val_len)?.to_vec())
            }
            _ => return Err(Error::Corruption("invalid overlay WAL op tag".into())),
        };
        out.insert(key, value);
    }
    cursor.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Limits, Store,
        test_support::{create_store, open_store},
        transaction::delta_overlay::DEFAULT_KV_COMMIT_TIMEOUT,
    };
    use std::fs;

    #[test]
    fn wal_torn_tail_recovery_and_corruption_detection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::default();
        let store = create_store(dir.path(), "wal-unit.img", 32 << 20, limits.clone());
        store.commit_kv_ops(
            &[KvOp::Put(b"k1", b"v1"), KvOp::Put(b"k2", b"v2")],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        store.put_kv(b"k3", b"v3")?;
        let wal_path = store.overlay_wal_path()?;
        drop(store);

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

        let reopened = open_store(dir.path(), "wal-unit.img", limits.clone());
        assert_eq!(
            (
                reopened.get(b"k1")?.unwrap().as_slice(),
                reopened.get(b"k2")?.unwrap().as_slice(),
                reopened.get(b"k3")?.unwrap().as_slice(),
                fs::metadata(&wal_path)?.len()
            ),
            (
                b"v1".as_slice(),
                b"v2".as_slice(),
                b"v3".as_slice(),
                original_len
            )
        );
        drop(reopened);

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
            Store::open(
                std::slice::from_ref(&dir.path().join("wal-unit.img")),
                limits
            ),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn group_commit_coalesces_concurrent_writers_and_recovers_all_epochs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(
            dir.path(),
            "wal-group-commit.img",
            64 << 20,
            Limits::default(),
        );
        let (threads, ops_per_thread) = (8usize, 12usize);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
        let syncs_before = wal_sync_count();
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let (s, b) = (store.clone(), barrier.clone());
                std::thread::spawn(move || {
                    b.wait();
                    for step in 0..ops_per_thread {
                        let key = format!("gc/{tid:02}/{step:03}");
                        if step % 5 == 4 {
                            let victim = format!("gc/{tid:02}/{:03}", step - 1);
                            s.commit_kv_ops(
                                &[
                                    KvOp::Put(key.as_bytes(), b"live"),
                                    KvOp::Delete(victim.as_bytes()),
                                ],
                                DEFAULT_KV_COMMIT_TIMEOUT,
                            )
                            .unwrap();
                        } else {
                            s.put_kv(
                                key.as_bytes(),
                                &vec![(tid * 13 + step) as u8; 128 + (step % 3) * 2048],
                            )
                            .unwrap();
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let total_syncs = wal_sync_count() - syncs_before;
        assert!(total_syncs > 0 && total_syncs <= threads * ops_per_thread);
        drop(store);

        let reopened = open_store(dir.path(), "wal-group-commit.img", Limits::default());
        for tid in 0..threads {
            for step in 0..ops_per_thread {
                let key = format!("gc/{tid:02}/{step:03}");
                if step % 5 == 3 {
                    assert!(
                        reopened.get(key.as_bytes())?.is_none(),
                        "deleted key {key} should stay deleted"
                    );
                } else if step % 5 == 4 {
                    assert_eq!(reopened.get(key.as_bytes())?.unwrap().as_slice(), b"live");
                } else {
                    assert_eq!(
                        reopened.get(key.as_bytes())?.unwrap().as_slice(),
                        vec![(tid * 13 + step) as u8; 128 + (step % 3) * 2048].as_slice()
                    );
                }
            }
        }

        reopened.flush_delta_overlay()?;
        let barrier2 = std::sync::Arc::new(std::sync::Barrier::new(4));
        let handles2: Vec<_> = (0..4usize)
            .map(|tid| {
                let (s, b) = (reopened.clone(), barrier2.clone());
                std::thread::spawn(move || {
                    b.wait();
                    s.put_kv(format!("gc2/{tid:02}").as_bytes(), b"epoch2-ok")
                        .unwrap();
                })
            })
            .collect();
        for h in handles2 {
            h.join().unwrap();
        }
        drop(reopened);

        let reopened2 = open_store(dir.path(), "wal-group-commit.img", Limits::default());
        for tid in 0..4usize {
            assert_eq!(
                reopened2
                    .get(format!("gc2/{tid:02}").as_bytes())?
                    .unwrap()
                    .as_slice(),
                b"epoch2-ok"
            );
        }
        assert_eq!(
            reopened2.get(b"gc/00/000")?.unwrap().as_slice(),
            vec![0u8; 128].as_slice()
        );
        Ok(())
    }
}
