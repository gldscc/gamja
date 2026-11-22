use super::{Journal, RECYCLE_BYTES};
use crate::blob::{
    EncodedBlob, NativeBlob,
    journal::{FRAME_BYTES, Frame, MAX_FRAMES, visit_range},
};
use contracts::frames::{Bytes, FrameSink};
use model::*;
use std::sync::{Arc, atomic::Ordering};
use volume::{
    Store,
    budget::MemoryLease,
    journal::{ApprovedExtent, Record, Shard},
};

pub(super) const MUTATION_BYTES: usize = 4 + 32 + 4 + 32;
pub(super) const MAX_DESCRIPTOR_BYTES: usize =
    4 + MAX_PUBLICATION_RESULT_BYTES + MAX_FRAMES * FRAME_BYTES;
pub(super) const DESCRIPTOR_MEMORY: usize = 2 * MAX_DESCRIPTOR_BYTES + 1024;
const INLINE: &[u8; 4] = b"OBI2";
const INLINE_PAIR: &[u8; 4] = b"OIP2";
const INLINE_HEADER: usize = 4 + 32;
const INLINE_PAIR_HEADER: usize = 4 + 32 + 32 + 2;

pub(super) fn key_hash(dataset: DatasetId, key: &str) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(&dataset.0.to_be_bytes());
    hash.update(key.as_bytes());
    *hash.finalize().as_bytes()
}

pub(super) fn corrupt(message: &str) -> Error {
    Error::Corruption(message.into())
}

pub(super) fn encode_descriptor(object: &ObjectInfo, encoded: &EncodedBlob) -> Result<Vec<u8>> {
    let object = encode_publication_result(object)?;
    let mut bytes = Vec::with_capacity(4 + object.len() + encoded.chunks.len() * FRAME_BYTES);
    bytes.extend((object.len() as u32).to_be_bytes());
    bytes.extend(object);
    Frame::encode_specs(encoded, &mut bytes);
    Ok(bytes)
}

pub(super) struct Descriptor {
    pub object: ObjectInfo,
    pub frames: Vec<Frame>,
    pub memory: MemoryLease,
}

#[derive(Clone, Copy)]
pub(super) struct Entry {
    pub approved: ApprovedExtent,
    pub key_hash: [u8; 32],
    position: u64,
    bytes: u64,
    pub last: bool,
    description_bytes: usize,
    description_hash: [u8; 32],
}

struct InlinePart<'a> {
    key_hash: [u8; 32],
    position: usize,
    descriptor: &'a [u8],
}

fn descriptor_parts(bytes: &[u8]) -> Result<(&[u8], &[[u8; FRAME_BYTES]])> {
    let (size, contents) = bytes
        .split_first_chunk::<4>()
        .ok_or_else(|| corrupt("Native S3 journal object descriptor length differs"))?;
    let size = u32::from_be_bytes(*size) as usize;
    let (object, frame_bytes) = contents
        .split_at_checked(size)
        .filter(|_| size <= MAX_PUBLICATION_RESULT_BYTES)
        .ok_or_else(|| corrupt("Native S3 journal object descriptor length differs"))?;
    let (specs, remainder) = frame_bytes.as_chunks::<FRAME_BYTES>();
    if !remainder.is_empty() || specs.len() > MAX_FRAMES {
        return Err(corrupt("Native S3 journal frame table length differs"));
    }
    Ok((object, specs))
}

fn reuses_only(descriptor: &[u8]) -> bool {
    descriptor_parts(descriptor).is_ok_and(|(_, frames)| {
        frames
            .iter()
            .all(|spec| Frame::decode(spec).is_ok_and(|frame| frame.stored() == 0))
    })
}

fn inline_parts(mutation: &[u8]) -> Result<(InlinePart<'_>, Option<InlinePart<'_>>)> {
    let invalid = || corrupt("invalid inline Native S3 descriptor layout");
    if mutation.starts_with(INLINE) {
        let (header, descriptor) = mutation
            .split_at_checked(INLINE_HEADER)
            .ok_or_else(invalid)?;
        if descriptor.len() < 4 {
            return Err(invalid());
        }
        return Ok((
            InlinePart {
                key_hash: header[4..].try_into().unwrap(),
                position: INLINE_HEADER,
                descriptor,
            },
            None,
        ));
    }
    if !mutation.starts_with(INLINE_PAIR) {
        return Err(invalid());
    }
    let (header, descriptors) = mutation
        .split_at_checked(INLINE_PAIR_HEADER)
        .ok_or_else(invalid)?;
    let split = usize::from(u16::from_be_bytes(header[68..].try_into().unwrap()));
    let (left, right) = descriptors.split_at_checked(split).ok_or_else(invalid)?;
    let left_hash = header[4..36].try_into().unwrap();
    let right_hash = header[36..68].try_into().unwrap();
    if left.len() < 4 || right.len() < 4 || left_hash == right_hash {
        return Err(invalid());
    }
    Ok((
        InlinePart {
            key_hash: left_hash,
            position: INLINE_PAIR_HEADER,
            descriptor: left,
        },
        Some(InlinePart {
            key_hash: right_hash,
            position: INLINE_PAIR_HEADER + split,
            descriptor: right,
        }),
    ))
}

impl Entry {
    pub fn mutation(key: [u8; 32], description: &[u8]) -> [u8; MUTATION_BYTES] {
        let mut mutation = [0; MUTATION_BYTES];
        mutation[..4].copy_from_slice(b"OBJ2");
        mutation[4..36].copy_from_slice(&key);
        mutation[36..40].copy_from_slice(&(description.len() as u32).to_be_bytes());
        mutation[40..].copy_from_slice(blake3::hash(description).as_bytes());
        mutation
    }

    pub fn pair(
        left: [u8; MUTATION_BYTES],
        right: [u8; MUTATION_BYTES],
        left_bytes: u32,
    ) -> [u8; 8 + 2 * MUTATION_BYTES] {
        let mut pair = [0; 8 + 2 * MUTATION_BYTES];
        pair[..4].copy_from_slice(b"OBP2");
        pair[4..8].copy_from_slice(&left_bytes.to_be_bytes());
        pair[8..8 + MUTATION_BYTES].copy_from_slice(&left);
        pair[8 + MUTATION_BYTES..].copy_from_slice(&right);
        pair
    }

    pub fn inline_mutation(key_hash: [u8; 32], descriptor: &[u8]) -> Option<Vec<u8>> {
        let size = INLINE_HEADER.checked_add(descriptor.len())?;
        if size > volume::journal::MAX_MUTATION_BYTES || !reuses_only(descriptor) {
            return None;
        }
        let mut mutation = Vec::with_capacity(size);
        mutation.extend_from_slice(INLINE);
        mutation.extend_from_slice(&key_hash);
        mutation.extend_from_slice(descriptor);
        Some(mutation)
    }

    pub fn inline_pair_mutation(parts: [([u8; 32], &[u8]); 2]) -> Option<Vec<u8>> {
        let [(left_key, left), (right_key, right)] = parts;
        let size = INLINE_PAIR_HEADER
            .checked_add(left.len())?
            .checked_add(right.len())?;
        if size > volume::journal::MAX_MUTATION_BYTES
            || left_key == right_key
            || !reuses_only(left)
            || !reuses_only(right)
        {
            return None;
        }
        let mut mutation = Vec::with_capacity(size);
        mutation.extend_from_slice(INLINE_PAIR);
        mutation.extend_from_slice(&left_key);
        mutation.extend_from_slice(&right_key);
        mutation.extend_from_slice(&u16::try_from(left.len()).ok()?.to_be_bytes());
        mutation.extend_from_slice(left);
        mutation.extend_from_slice(right);
        Some(mutation)
    }

    pub fn decode(record: &Record) -> Result<[Option<Self>; 2]> {
        let mutation = record.mutation();
        if mutation.starts_with(INLINE) || mutation.starts_with(INLINE_PAIR) {
            let approved = record.approved_extent();
            if record.payload_bytes() != 0 || approved.extent().hash() != [0; 32] {
                return Err(corrupt("inline Native S3 approval has a payload extent"));
            }
            let (first, second) = inline_parts(mutation)?;
            let last = second.is_none();
            Ok([
                Some(Self::inline_entry(approved, first, last)),
                second.map(|part| Self::inline_entry(approved, part, true)),
            ])
        } else if mutation.starts_with(b"OBP2") && mutation.len() == 8 + 2 * MUTATION_BYTES {
            let first = u64::from(u32::from_be_bytes(mutation[4..8].try_into().unwrap()));
            let second = record
                .payload_bytes()
                .checked_sub(first)
                .ok_or_else(|| corrupt("paired Native S3 publication exceeds its extent"))?;
            let left =
                Self::decode_part(record, &mutation[8..8 + MUTATION_BYTES], 0, first, false)?;
            let right =
                Self::decode_part(record, &mutation[8 + MUTATION_BYTES..], first, second, true)?;
            if left.key_hash == right.key_hash {
                return Err(corrupt("paired Native S3 publication uses the same key"));
            }
            Ok([Some(left), Some(right)])
        } else {
            Ok([
                Some(Self::decode_part(
                    record,
                    mutation,
                    0,
                    record.payload_bytes(),
                    true,
                )?),
                None,
            ])
        }
    }

    fn inline_entry(approved: ApprovedExtent, part: InlinePart<'_>, last: bool) -> Self {
        Self {
            approved,
            key_hash: part.key_hash,
            position: part.position as u64,
            bytes: 0,
            last,
            description_bytes: part.descriptor.len(),
            description_hash: [0; 32],
        }
    }

    pub(super) fn is_inline(&self) -> bool {
        self.bytes == 0
    }

    fn decode_part(
        record: &Record,
        mutation: &[u8],
        position: u64,
        bytes: u64,
        last: bool,
    ) -> Result<Self> {
        if mutation.len() != MUTATION_BYTES || &mutation[..4] != b"OBJ2" {
            return Err(corrupt("unknown Native S3 publication record"));
        }
        let description_bytes = u32::from_be_bytes(mutation[36..40].try_into().unwrap()) as usize;
        if !(4..=MAX_DESCRIPTOR_BYTES).contains(&description_bytes)
            || bytes < description_bytes as u64
            || bytes - description_bytes as u64 > contracts::MAX_BUFFERED_PUT_BYTES as u64
        {
            return Err(corrupt("Native S3 journal descriptor exceeds its bound"));
        }
        Ok(Self {
            approved: record.approved_extent(),
            key_hash: mutation[4..36].try_into().unwrap(),
            position,
            bytes,
            last,
            description_bytes,
            description_hash: mutation[40..].try_into().unwrap(),
        })
    }

    pub(super) fn verify_payload(
        record: &Record,
        store: &Store,
        read: &mut dyn FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        let mut scratch = [0; volume::PAGE_BYTES];
        for entry in Self::decode(record)?.into_iter().flatten() {
            if entry.is_inline() {
                entry.describe_inline(store, record.mutation())?;
                continue;
            }
            let descriptor = entry.describe_with(store, |out| read(entry.position, out))?;
            let mut at = entry.position + entry.description_bytes as u64;
            for &frame in &descriptor.frames {
                frame.verify_stored(at, &mut scratch, read)?;
                at += frame.stored();
            }
        }
        Ok(())
    }

    pub fn describe(&self, shard: &Shard, store: &Store) -> Result<Descriptor> {
        if self.is_inline() {
            return shard.with_approved_mutation(self.approved, |mutation| {
                self.describe_inline(store, mutation)
            });
        }
        self.describe_with(store, |out| {
            shard.read_part(self.approved.extent(), self.position, out)
        })
    }

    fn describe_inline(&self, store: &Store, mutation: &[u8]) -> Result<Descriptor> {
        let (first, second) = inline_parts(mutation)?;
        let part = match (self.last, second) {
            (true, Some(second)) => second,
            _ => first,
        };
        self.describe_inline_part(store, part)
    }

    pub(super) fn describe_inline_pair(
        &self,
        second: &Self,
        shard: &Shard,
        store: &Store,
    ) -> Result<[Descriptor; 2]> {
        if !self.is_inline()
            || self.last
            || !second.is_inline()
            || !second.last
            || self.approved != second.approved
        {
            return Err(corrupt("inline Native S3 pair differs from its approval"));
        }
        shard.with_approved_mutation(self.approved, |mutation| {
            let (left, right) = inline_parts(mutation)?;
            let right =
                right.ok_or_else(|| corrupt("inline Native S3 checkpoint pair is missing"))?;
            Ok([
                self.describe_inline_part(store, left)?,
                second.describe_inline_part(store, right)?,
            ])
        })
    }

    fn describe_inline_part(&self, store: &Store, part: InlinePart<'_>) -> Result<Descriptor> {
        if part.key_hash != self.key_hash
            || part.position as u64 != self.position
            || part.descriptor.len() != self.description_bytes
        {
            return Err(corrupt("inline Native S3 descriptor identity differs"));
        }
        let memory = store.reserve_memory(DESCRIPTOR_MEMORY)?;
        let (object, frames) = self.parse_descriptor(part.descriptor)?;
        Self::finish_descriptor(memory, object, frames)
    }

    fn describe_with(
        &self,
        store: &Store,
        read: impl FnOnce(&mut [u8]) -> Result<()>,
    ) -> Result<Descriptor> {
        let memory = store.reserve_memory(DESCRIPTOR_MEMORY)?;
        let mut bytes = vec![0; self.description_bytes];
        read(&mut bytes)?;
        if *blake3::hash(&bytes).as_bytes() != self.description_hash {
            return Err(corrupt("Native S3 journal descriptor digest differs"));
        }
        let (object, frames) = self.parse_descriptor(&bytes)?;
        drop(bytes);
        Self::finish_descriptor(memory, object, frames)
    }

    fn parse_descriptor(&self, bytes: &[u8]) -> Result<(ObjectInfo, Vec<Frame>)> {
        let (object, specs) = descriptor_parts(bytes)?;
        let object = decode_publication_result(object)?;
        let frames = specs
            .iter()
            .map(Frame::decode)
            .collect::<Result<Vec<_>>>()?;
        let ObjectReference::Blob(receipt) = &object.reference else {
            return Err(corrupt("Native S3 journal descriptor is not a Blob"));
        };
        let stored = if self.is_inline() {
            0
        } else {
            self.bytes - self.description_bytes as u64
        };
        if key_hash(object.dataset_id, &object.key) != self.key_hash
            || object.size != frames.iter().map(|frame| frame.logical()).sum::<u64>()
            || stored != frames.iter().map(|frame| frame.stored()).sum::<u64>()
            || object.size > contracts::MAX_BUFFERED_PUT_BYTES as u64
            || object.content_hash != Some(receipt.content_hash)
        {
            return Err(corrupt("Native S3 journal descriptor identity differs"));
        }
        Ok((object, frames))
    }

    fn finish_descriptor(
        mut memory: MemoryLease,
        object: ObjectInfo,
        frames: Vec<Frame>,
    ) -> Result<Descriptor> {
        memory.resize(
            object.key.capacity()
                + object.application_metadata.capacity()
                + frames.capacity() * size_of::<Frame>()
                + 1024,
        )?;
        Ok(Descriptor {
            object,
            frames,
            memory,
        })
    }

    pub fn address(&self, shard: &Shard, offset: u64, bytes: usize) -> Result<volume::Address> {
        if self.is_inline() {
            return Err(corrupt("inline Native S3 descriptor has no frame address"));
        }
        shard.segment_address(
            self.approved.extent(),
            self.position + self.description_bytes as u64 + offset,
            bytes,
        )
    }

    pub fn fetch(&self, shard: &Shard, offset: u64, bytes: &mut [u8]) -> Result<()> {
        if self.is_inline() {
            return Err(corrupt("inline Native S3 descriptor has no stored frame"));
        }
        shard.read_part(
            self.approved.extent(),
            self.position + self.description_bytes as u64 + offset,
            bytes,
        )
    }
}

pub(super) struct Body {
    pub entry: Entry,
    pub receipt: PreparedReceipt,
    pub frames: Vec<Frame>,
    pub journal: Arc<Journal>,
    pub index: usize,
    pub _memory: MemoryLease,
    pub snapshot: volume::Snapshot,
}

struct OwnedFrame {
    bytes: Vec<u8>,
    _work: Arc<MemoryLease>,
}

impl AsRef<[u8]> for OwnedFrame {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        let log = &self.journal.logs[self.index];
        if log.readers.fetch_sub(1, Ordering::AcqRel) == 1
            && log.shard.committed_payload_tail() >= RECYCLE_BYTES
        {
            self.journal.wake();
        }
    }
}

impl contracts::shard::ReadBody for Body {
    fn copy(
        self: Box<Self>,
        offset: u64,
        length: u64,
        output: &mut dyn std::io::Write,
    ) -> Result<()> {
        let log = &self.journal.logs[self.index];
        let _work = self.journal.store.reserve_memory(crate::blob::READ_BYTES)?;
        NativeBlob::read_journal(
            &self.receipt,
            &self.snapshot,
            &self.frames,
            offset
                ..offset
                    .checked_add(length)
                    .ok_or(Error::InvalidArgument("range exceeds Native S3 object"))?,
            |offset, bytes| self.entry.fetch(&log.shard, offset, bytes),
            output,
        )
    }

    fn supports_frames(&self) -> bool {
        self.journal.logs[self.index].shard.is_segmented()
            && !self.frames.is_empty()
            && self.frames.iter().all(|frame| frame.is_raw())
    }

    fn frames(self: Box<Self>, offset: u64, length: u64, sink: &mut dyn FrameSink) -> Result<()> {
        if !self.supports_frames() {
            return Err(Error::InvalidArgument("owned frames unavailable"));
        }
        if length == 0 {
            return self.copy(offset, length, &mut std::io::sink());
        }
        let frame_bytes = sink.frame_bytes();
        if frame_bytes == 0 {
            return Err(Error::InvalidArgument("zero frame capacity"));
        }
        let log = &self.journal.logs[self.index];
        // Each RAW chunk is fetched once. The descriptor bounds all retained Vecs
        // together by MAX_BUFFERED_PUT_BYTES, below the existing read reservation.
        const { assert!(contracts::MAX_BUFFERED_PUT_BYTES < crate::blob::READ_BYTES) };
        let work = Arc::new(self.journal.store.reserve_memory(crate::blob::READ_BYTES)?);
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("range exceeds Native S3 object"))?;
        visit_range(
            &self.receipt,
            &self.frames,
            offset..end,
            |frame, at, slice| {
                let first = sink.reserve_credit()?;
                let bytes =
                    frame.fetch(at, &mut |at, bytes| self.entry.fetch(&log.shard, at, bytes))?;
                let bytes = Bytes::from_owner(OwnedFrame {
                    bytes,
                    _work: work.clone(),
                });
                let stop = slice.start + slice.len().min(frame_bytes);
                sink.push(first, bytes.slice(slice.start..stop))?;
                let mut start = stop;
                while start < slice.end {
                    let credit = sink.reserve_credit()?;
                    let stop = start + (slice.end - start).min(frame_bytes);
                    sink.push(credit, bytes.slice(start..stop))?;
                    start = stop;
                }
                Ok(())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::journal::publish::Target;
    use contracts::frames::FrameCredit;
    use std::{fs::OpenOptions, os::unix::fs::FileExt};
    use volume::Limits;

    #[test]
    fn pending_raw_frames_verify_before_emitting_and_keep_only_loan_memory() -> Result<()> {
        struct Retain<'a> {
            readers: &'a std::sync::atomic::AtomicUsize,
            frames: Vec<Bytes>,
            cancel_after: Option<usize>,
        }
        impl FrameSink for Retain<'_> {
            fn frame_bytes(&self) -> usize {
                16 * 1024
            }

            fn reserve_credit(&mut self) -> Result<FrameCredit> {
                assert_eq!(self.readers.load(Ordering::Acquire), 1);
                if self.cancel_after == Some(self.frames.len()) {
                    return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
                }
                Ok(Box::new(()))
            }

            fn push(&mut self, _credit: FrameCredit, bytes: Bytes) -> Result<()> {
                assert!(!bytes.is_empty() && bytes.len() <= self.frame_bytes());
                self.frames.push(bytes);
                Ok(())
            }

            fn push_copy(&mut self, _credit: FrameCredit, _bytes: &[u8]) -> Result<()> {
                panic!("verified RAW bytes should be transferred by ownership")
            }
        }

        let dir = tempfile::tempdir()?;
        let pool =
            crate::Pool::create_image(dir.path().join("pool"), 512 << 20, Limits::default())?;
        let sidecar = dir.path().join("journal");
        let journal = Arc::new(Journal::open(
            &sidecar,
            true,
            true,
            pool.raw_store(),
            pool.metadata(),
            pool.blob(),
            pool.objects(),
        )?);
        let service = journal.clone().service(pool.objects(), 0);
        let dataset = DatasetId(3);
        let key = "retained-raw-frames";
        let mut payload = vec![0; contracts::MAX_BUFFERED_PUT_BYTES];
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"incompressible journal fixture");
        hasher.finalize_xof().fill(&mut payload);
        journal.put(dataset, key, &payload, ObjectCondition::Any, b"")?;

        let index = Journal::index(key_hash(dataset, key));
        let log = &journal.logs[index];
        let entry = log.entries()?[0];
        let descriptor = entry.describe(&log.shard, &journal.store)?;
        assert!(descriptor.frames.len() > 1 && descriptor.frames.iter().all(|f| f.is_raw()));
        let final_bytes = descriptor.frames.last().unwrap().stored();
        drop(descriptor);

        let mut sink = Retain {
            readers: &log.readers,
            frames: Vec::new(),
            cancel_after: None,
        };
        let reply = service.open_read(dataset, key).expect("pending body")?;
        assert!(reply.body.supports_frames());
        assert_eq!(journal.store.activity().read_views, 1);
        let range = 61..payload.len() - 37;
        reply
            .body
            .frames(range.start as u64, range.len() as u64, &mut sink)?;
        assert_eq!(sink.frames.concat(), payload[range]);
        assert_eq!(log.readers.load(Ordering::Acquire), 0);
        assert_eq!(journal.store.activity().read_views, 0);
        let last = sink.frames.last().unwrap().clone();
        let retained = journal.store.budget_stats().used_bytes;
        sink.frames.clear();
        assert_eq!(journal.store.budget_stats().used_bytes, retained);
        drop(last);
        assert_eq!(
            journal.store.budget_stats().used_bytes,
            retained - crate::blob::READ_BYTES
        );

        sink.cancel_after = Some(1);
        let reply = service.open_read(dataset, key).expect("pending body")?;
        assert!(
            matches!(reply.body.frames(0, payload.len() as u64, &mut sink), Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::BrokenPipe)
        );
        assert_eq!(log.readers.load(Ordering::Acquire), 0);
        assert_eq!(journal.store.activity().read_views, 0);
        assert_eq!(journal.store.budget_stats().used_bytes, retained);
        sink.frames.clear();
        assert_eq!(
            journal.store.budget_stats().used_bytes,
            retained - crate::blob::READ_BYTES
        );
        sink.cancel_after = None;

        let final_at = (payload.len() as u64) - final_bytes;
        let address = entry.address(&log.shard, final_at, 1)?;
        let file = OpenOptions::new().write(true).open(
            sidecar
                .join(index.to_string())
                .join(format!("payload-{:016x}", address.segment)),
        )?;
        file.write_all_at(&[payload[final_at as usize] ^ 1], u64::from(address.offset))?;
        let reply = service.open_read(dataset, key).expect("pending body")?;
        assert!(matches!(
            reply.body.frames(0, payload.len() as u64, &mut sink),
            Err(Error::Corruption(_))
        ));
        assert_eq!(sink.frames.concat(), payload[..final_at as usize]);
        assert_eq!(log.readers.load(Ordering::Acquire), 0);
        sink.frames.clear();

        let mixed_key = "mixed-codec-fallback";
        let mut mixed = vec![23; payload.len()];
        hasher.update(b"independent mixed-codec payload");
        hasher.finalize_xof().fill(&mut mixed[..payload.len() / 2]);
        journal.put(dataset, mixed_key, &mixed, ObjectCondition::Any, b"")?;
        let hash = key_hash(dataset, mixed_key);
        let log = &journal.logs[Journal::index(hash)];
        let entry = *log
            .entries()?
            .iter()
            .find(|entry| entry.key_hash == hash)
            .unwrap();
        let descriptor = entry.describe(&log.shard, &journal.store)?;
        assert!(descriptor.frames.iter().any(|f| f.is_raw()));
        assert!(
            descriptor
                .frames
                .iter()
                .any(|f| f.stored() < f.logical() && f.stored() != 0)
        );
        drop(descriptor);
        let reply = service
            .open_read(dataset, mixed_key)
            .expect("pending body")?;
        assert!(!reply.body.supports_frames());
        let mut out = Vec::new();
        reply.body.copy(77, (mixed.len() - 114) as u64, &mut out)?;
        assert_eq!(out, mixed[77..mixed.len() - 37]);
        Ok(())
    }

    #[test]
    fn inline_pair_retains_both_descriptors_through_reopen_and_checkpoint() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let sidecar = dir.path().join("journal");
        let attach = |pool: &crate::Pool, create| {
            Journal::open(
                &sidecar,
                create,
                true,
                pool.raw_store(),
                pool.metadata(),
                pool.blob(),
                pool.objects(),
            )
        };
        let dataset = DatasetId(3);
        let key = "inline-left";
        let index = Journal::index(key_hash(dataset, key));
        let other = (0..32)
            .map(|n| format!("inline-right-{n}"))
            .find(|key| Journal::index(key_hash(dataset, key)) == index)
            .expect("same-shard key");
        let pool = crate::Pool::create_image(&image, 256 << 20, Limits::default())?;
        let journal = attach(&pool, true)?;
        let log = &journal.logs[index];
        let empty = pool.blob().encode_small(dataset, b"")?;
        let raw = pool.blob().encode_small(dataset, b"stored frame")?;
        let pending = log.entries()?;
        let prepare = |key, part, encoded| {
            journal.prepare_publication(
                log,
                &pending,
                Target::new(dataset, key, ObjectCondition::Any, b""),
                encoded,
                OperationId(log.shard.next_operation_id_for_part(part)?),
            )
        };
        let left = prepare(key, 0, &empty)?;
        let right = prepare(&other, 1, &empty)?;
        let raw = prepare(key, 0, &raw)?;
        drop(pending);

        let left_hash = key_hash(dataset, key);
        let right_hash = key_hash(dataset, &other);
        assert!(Entry::inline_mutation(left_hash, &raw.descriptor).is_none());
        assert!(
            Entry::inline_pair_mutation([
                (left_hash, &raw.descriptor),
                (right_hash, &right.descriptor),
            ])
            .is_none()
        );
        let mutation = Entry::inline_pair_mutation([
            (left_hash, &left.descriptor),
            (right_hash, &right.descriptor),
        ])
        .expect("bounded empty objects fit together");
        let tail = log.shard.committed_payload_tail();
        log.shard.append_proof_only()?.publish(&mutation)?;
        assert_eq!(log.shard.committed_payload_tail(), tail);
        drop(journal);
        drop(pool);

        let pool = crate::Pool::open(&[image], Limits::default())?;
        let store = pool.raw_store();
        store.enable_device_queue()?;
        let journal = attach(&pool, false)?;
        let log = &journal.logs[index];
        let [first, second] = {
            let pending = log.entries()?;
            assert_eq!(pending.len(), 2);
            [pending[0], pending[1]]
        };
        assert!(first.is_inline() && second.is_inline());
        assert!(!first.last && second.last);
        assert_eq!(first.approved, second.approved);
        let reads = || -> Result<u64> {
            Ok(store
                .device_io_stats()?
                .iter()
                .map(|device| device.by_op[volume::device::IoOp::Read as usize].operations)
                .sum())
        };
        let before = reads()?;
        let independent = [
            first.describe(&log.shard, &store)?,
            second.describe(&log.shard, &store)?,
        ];
        let separate_reads = reads()? - before;
        let pair = [first, second];
        let mut lanes: [&[Entry]; 2] = [&[], &[]];
        lanes[index] = &pair;
        let before = reads()?;
        let mut grouped = journal.describe_checkpoint(lanes)?;
        let grouped_reads = reads()? - before;
        // This record is larger than the compact proof. Each lookup checks the
        // compact location and then reads the full proof.
        assert_eq!((separate_reads, grouped_reads), (4, 2));
        for (actual, expected) in grouped[index].drain(..).zip(independent) {
            assert_eq!(actual.object, expected.object);
            assert_eq!(actual.frames.len(), expected.frames.len());
        }
        assert_eq!(journal.checkpoint_step()?, 2);
        assert_eq!(
            first.describe(&log.shard, &journal.store)?.object,
            left.object
        );
        assert_eq!(
            second.describe(&log.shard, &journal.store)?.object,
            right.object
        );
        Ok(())
    }

    #[test]
    fn checkpoint_verifies_a_frame_published_before_its_dedup_hit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let pool = crate::Pool::create_image(&image, 256 << 20, Limits::default())?;
        let journal = Journal::open(
            &dir.path().join("journal"),
            true,
            true,
            pool.raw_store(),
            pool.metadata(),
            pool.blob(),
            pool.objects(),
        )?;
        let dataset = DatasetId(3);
        let body = vec![5; 64 * 1024];
        let good = pool.blob().encode_small(dataset, &body)?;
        let mut damaged = pool.blob().encode_small(dataset, &body)?;
        journal.put(dataset, "first", &body, ObjectCondition::Any, &[])?;
        assert_eq!(journal.checkpoint_step()?, 1);
        journal.publish_encoded(
            Target::new(dataset, "second", ObjectCondition::Any, &[]),
            &good,
            None,
            None,
        )?;
        assert_eq!(journal.checkpoint_step()?, 1);

        // The checksum describes the new frame, but its contents disagree with the indexed chunk.
        damaged.chunks[0]
            .payload
            .as_mut()
            .unwrap()
            .owned_bytes_mut()[0] ^= 1;
        journal.publish_encoded(
            Target::new(dataset, "damaged", ObjectCondition::Any, &[]),
            &damaged,
            None,
            None,
        )?;
        let generation = pool.raw_store().generation()?;
        assert!(matches!(
            journal.checkpoint_step(),
            Err(Error::Corruption(_))
        ));
        assert_eq!(pool.raw_store().generation()?, generation);
        Ok(())
    }

    #[test]
    fn framed_recovery_rejects_a_damaged_descriptor_or_frame() -> Result<()> {
        for descriptor in [true, false] {
            let dir = tempfile::tempdir()?;
            let image = dir.path().join("pool");
            let sidecar = dir.path().join("journal");
            let dataset = DatasetId(3);
            let key = "verified-frame";
            let index = Journal::index(key_hash(dataset, key));
            let attach = |pool: &crate::Pool, create| {
                Journal::open(
                    &sidecar,
                    create,
                    true,
                    pool.raw_store(),
                    pool.metadata(),
                    pool.blob(),
                    pool.objects(),
                )
            };
            let pool = crate::Pool::create_image(&image, 512 << 20, Limits::default())?;
            let journal = attach(&pool, true)?;
            journal.put(
                dataset,
                key,
                &vec![5; 128 * 1024],
                ObjectCondition::Any,
                b"",
            )?;
            let log = &journal.logs[index];
            let entry = log.entries()?[0];
            let body = entry.address(&log.shard, 0, 1)?;
            assert!(entry.describe(&log.shard, &journal.store)?.frames[0].stored() < 128 * 1024);
            log.shard.visit_pending(|record| {
                assert!(record.is_framed());
                Ok(())
            })?;
            let at = u64::from(body.offset)
                - if descriptor {
                    entry.description_bytes as u64
                } else {
                    0
                };
            drop(journal);
            drop(pool);

            let root = sidecar.join(index.to_string());
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.join(format!("payload-{:016x}", body.segment)))?;
            let mut byte = [0];
            file.read_exact_at(&mut byte, at)?;
            file.write_all_at(&[byte[0] ^ 1], at)?;
            file.sync_all()?;
            let pool = crate::Pool::open(&[image], Limits::default())?;
            let failed = attach(&pool, false);
            assert!(matches!(failed, Err(Error::Corruption(_))));
        }
        Ok(())
    }

    #[test]
    fn mixed_legacy_and_framed_records_recover_in_one_shard() -> Result<()> {
        use contracts::ObjectService;
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool");
        let sidecar = dir.path().join("journal");
        let dataset = DatasetId(3);
        let old_key = "legacy-published";
        let hash = key_hash(dataset, old_key);
        let index = Journal::index(hash);
        let new_key = (0..64)
            .map(|n| format!("verified-{n}"))
            .find(|key| Journal::index(key_hash(dataset, key)) == index)
            .expect("same-shard key in fixture");
        let attach = |pool: &crate::Pool, create| {
            Journal::open(
                &sidecar,
                create,
                true,
                pool.raw_store(),
                pool.metadata(),
                pool.blob(),
                pool.objects(),
            )
        };
        let pool = crate::Pool::create_image(&image, 512 << 20, Limits::default())?;
        let journal = attach(&pool, true)?;
        let log = &journal.logs[index];
        let encoded = pool.blob().encode_small(dataset, b"older payload")?;
        let pending = log.entries()?;
        let older = journal.prepare_publication(
            log,
            &pending,
            Target::new(dataset, old_key, ObjectCondition::Any, b""),
            &encoded,
            OperationId(log.shard.next_operation_id()?),
        )?;
        log.shard
            .append_frames(&older.descriptor, encoded.payload_frames())?
            .publish(&older.mutation)?;
        drop(pending);
        let newer = journal.put(
            dataset,
            &new_key,
            b"newer payload",
            ObjectCondition::Any,
            b"",
        )?;
        drop(journal);
        drop(pool);

        let pool = crate::Pool::open(&[image], Limits::default())?;
        let journal = attach(&pool, false)?;
        assert_eq!(journal.checkpoint_step()?, 2);
        for (object, bytes) in [
            (older.object, b"older payload".as_slice()),
            (newer, b"newer payload"),
        ] {
            let mut out = Vec::new();
            assert_eq!(pool.objects().head_object(dataset, &object.key)?, object);
            pool.objects()
                .get_range(&object, 0, object.size, &mut out)?;
            assert_eq!(out, bytes);
        }
        Ok(())
    }
}
