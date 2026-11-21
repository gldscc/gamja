//! Drain-only physical replacement. Copy, fence source, activate target; never activate two owners.
use super::*;
use crate::format::transition::{INTENT_OFFSET, Phase, Record, TARGET_OFFSET};
pub const COPY_BUFFER_BYTES: usize = 1024 * 1024;
#[derive(Debug, Clone)]
pub struct ReplacementStats {
    pub copied_bytes: u64,
    pub generation: u64,
    pub source: PathBuf,
    pub target: PathBuf,
}
impl Group {
    pub fn replace_device(
        &mut self,
        id: u32,
        path: impl AsRef<Path>,
        image_capacity: Option<u64>,
        mut progress: impl FnMut(u64, u64) -> Result<()>,
    ) -> Result<ReplacementStats> {
        self.healthy()?;
        if !self.maintenance {
            return Err(Error::Conflict(
                "replacement requires drained maintenance".into(),
            ));
        }
        self.clear_reader()?;
        self.no_readers()?;
        self.rollback_uncommitted()?;
        let index = self
            .devices
            .iter()
            .position(|d| d.header.id == id)
            .ok_or(Error::NotFound)?;
        for d in &self.devices {
            if d.physical.same(path.as_ref())? {
                return Err(Error::Conflict(
                    "replacement target is already a member".into(),
                ));
            }
        }
        let source_name = self.devices[index]
            .physical
            .path
            .to_str()
            .filter(|s| !s.is_empty() && s.len() <= 2048)
            .ok_or(Error::InvalidArgument(
                "replacement source path must be bounded UTF8",
            ))?
            .to_owned();
        let mut record = Record {
            source: source_name,
            original_path_hash: self.replacement_anchor(index)?,
            phase: Phase::PendingTarget,
            header: self.devices[index].header.clone(),
            nonce: uuid()?,
            generation: self.generation(),
            capacity: self.devices[index].capacity,
            tail: self.committed.members[index].tail,
            root_digest: *blake3::hash(&self.committed.encode()?).as_bytes(),
        };
        let (target, fresh) = if let Some(capacity) = image_capacity {
            if path.as_ref().exists() {
                (Physical::open(path.as_ref())?, false)
            } else {
                (Physical::create_image(path.as_ref(), capacity)?, true)
            }
        } else {
            (Physical::open(path.as_ref())?, false)
        };
        if target.capacity < record.capacity || target.image != image_capacity.is_some() {
            return Err(Error::InvalidArgument(
                "replacement target type/capacity mismatch",
            ));
        }
        self.configure_new_io_file(&target.file)?;
        if !fresh {
            let mut prior = [0; PAGE_BYTES];
            let mut header = [0; PAGE_BYTES];
            io::read(&target.file, TARGET_OFFSET, &mut prior)?;
            io::read(&target.file, 0, &mut header)?;
            if DeviceHeader::decode(&header).is_ok() {
                return Err(Error::Conflict(
                    "replacement target is an active device".into(),
                ));
            }
            if let Ok(pending) = Record::decode(&prior) {
                record.nonce = pending.nonce;
                // A durable retry attempt can advance the source root while the
                // source still owns every byte. Recopy from that current root.
                let source_advanced = pending.generation < record.generation
                    && pending.source == record.source
                    && pending.original_path_hash == record.original_path_hash
                    && pending.header == record.header
                    && pending.capacity == record.capacity;
                if pending.phase != Phase::PendingTarget
                    || !(pending.same_transfer(&record) || source_advanced)
                {
                    return Err(Error::Conflict(
                        "replacement target does not match the pending transfer".into(),
                    ));
                }
                if header != prior {
                    // The first intent write can persist before the header mirror. No
                    // payload writes precede the mirror, so everything else must be zero.
                    target.require_blank_except(Some(TARGET_OFFSET))?;
                }
            } else {
                target.require_blank()?;
            }
        }
        if !target.same(path.as_ref())? {
            return Err(Error::Conflict(
                "replacement destination changed after verification".into(),
            ));
        }
        {
            let pending = record.encode();
            self.external_write(&target.file, TARGET_OFFSET, &pending)?;
            self.external_write(&target.file, 0, &pending)?;
        }
        self.external_sync(&target.file)?;
        let source = self.devices[index].physical.file.clone();
        let member = self.committed.members[index].clone();
        let copied =
            self.copy_replacement(&source, &target.file, &record, &member, &mut progress)?;
        self.external_sync(&target.file)?;
        if target.image {
            io::parent_sync(&target.path)?;
        }
        // No callback/cancellation point is allowed between durable source fencing and activation.
        {
            record.phase = Phase::RetiredSource;
            let retired = record.encode();
            self.write_page(index, INTENT_OFFSET, &retired)?;
            self.flush(index)?;
            self.write_page(index, 0, &retired)?;
            self.flush(index)?;
        }
        let target_header = record.target_header();
        self.external_write(&target.file, 0, &target_header.encode())?;
        self.external_sync(&target.file)?;
        let old = std::mem::replace(&mut self.devices[index].physical, target);
        self.devices[index].header = target_header;
        self.devices[index].cache = Mutex::new(HeaderEntries::default());
        let inventory = Arc::new(crate::space::BankCache::default());
        for device in &mut self.devices {
            device.inventory = inventory.clone();
        }
        let generation = self.commit(self.root())?;
        record.phase = Phase::ActivatedTarget;
        self.write_page(index, TARGET_OFFSET, &record.encode())?;
        self.flush(index)?;
        Ok(ReplacementStats {
            copied_bytes: copied,
            generation,
            source: old.path,
            target: self.devices[index].physical.path.clone(),
        })
    }

    fn replacement_anchor(&self, index: usize) -> Result<Option<[u8; 32]>> {
        let source = &self.devices[index];
        if !source.header.replacement {
            return Ok(None);
        }
        let mut page = [0; PAGE_BYTES];
        io::read(&source.physical.file, TARGET_OFFSET, &mut page)?;
        let proof = Record::decode(&page)?;
        if proof.phase != Phase::ActivatedTarget
            || !proof.matches_target(&source.header, self.generation())
        {
            return Err(Error::Corruption(
                "replacement source lacks its activated proof".into(),
            ));
        }
        Ok(Some(proof.original_path_hash()))
    }
    pub(super) fn external_write(
        &mut self,
        file: &IoFile,
        offset: u64,
        bytes: &[u8],
    ) -> Result<()> {
        let action = self.event();
        let result = if matches!(action, Some(FaultAction::FailBefore)) {
            Err(io_error())
        } else if let Some(FaultAction::Tear { bytes: n }) = action {
            io::write(file, offset, &bytes[..n.min(bytes.len())]).and_then(|_| Err(io_error()))
        } else {
            io::write(file, offset, bytes).and_then(|_| {
                if matches!(action, Some(FaultAction::FailAfter)) {
                    Err(io_error())
                } else {
                    Ok(())
                }
            })
        };
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    pub(super) fn external_sync(&mut self, file: &IoFile) -> Result<()> {
        let action = self.event();
        let result = if matches!(
            action,
            Some(FaultAction::FailBefore | FaultAction::Tear { .. })
        ) {
            Err(io_error())
        } else {
            file.sync_all().map_err(Error::from).and_then(|_| {
                if matches!(action, Some(FaultAction::FailAfter)) {
                    Err(io_error())
                } else {
                    Ok(())
                }
            })
        };
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn copy_replacement(
        &mut self,
        source: &IoFile,
        target: &IoFile,
        record: &Record,
        member: &Member,
        progress: &mut dyn FnMut(u64, u64) -> Result<()>,
    ) -> Result<u64> {
        let mut total = 0u64;
        ranges(source, record, member, |_, length| {
            total = total
                .checked_add(length)
                .ok_or(Error::InvalidArgument("copy size overflow"))?;
            Ok(())
        })?;
        copy_verified_ranges(source, target, record, member, Some(self), |copied| {
            progress(copied, total)
        })
    }
    /// Resume only a fenced source with matching durable intent and unchanged authoritative root.
    pub fn recover_replacement(
        source: impl AsRef<Path>,
        target: impl AsRef<Path>,
        root: &Root,
    ) -> Result<bool> {
        let source = Physical::open(source.as_ref())?;
        let target = Physical::open(target.as_ref())?;
        let mut header = [0; PAGE_BYTES];
        io::read(&target.file, 0, &mut header)?;
        if DeviceHeader::decode(&header).is_ok() {
            return Ok(false);
        }
        let mut page = [0; PAGE_BYTES];
        io::read(&target.file, TARGET_OFFSET, &mut page)?;
        let pending = Record::decode(&page)?;
        if pending.phase != Phase::PendingTarget || target.capacity < pending.capacity {
            return Err(Error::Conflict(
                "target is not an incomplete replacement".into(),
            ));
        }
        io::read(&source.file, 0, &mut header)?;
        if DeviceHeader::decode(&header).is_ok() {
            return Ok(false);
        }
        io::read(&source.file, INTENT_OFFSET, &mut page)?;
        let retired = Record::decode(&page)?;
        if !pending.matches_retired_source(&retired)
            || root.generation != pending.generation
            || blake3::hash(&root.encode()?).as_bytes() != &pending.root_digest
        {
            return Err(Error::Conflict(
                "replacement recovery identity/root mismatch".into(),
            ));
        }
        let member = root
            .members
            .iter()
            .find(|m| m.id == pending.header.id)
            .ok_or(Error::Corruption("replacement member missing".into()))?;
        copy_verified_ranges(&source.file, &target.file, &pending, member, None, |_| {
            Ok(())
        })?;
        target.file.sync_all()?;
        io::write(&source.file, 0, &retired.encode())?;
        source.file.sync_all()?;
        io::write(&target.file, 0, &pending.target_header().encode())?;
        target.file.sync_all()?;
        let mut ready = pending;
        ready.phase = Phase::ActivatedTarget;
        io::write(&target.file, TARGET_OFFSET, &ready.encode())?;
        target.file.sync_all()?;
        Ok(true)
    }
}

fn copy_verified_ranges(
    source: &IoFile,
    target: &IoFile,
    record: &Record,
    member: &Member,
    mut group: Option<&mut Group>,
    mut progress: impl FnMut(u64) -> Result<()>,
) -> Result<u64> {
    let mut buffer = vec![0; COPY_BUFFER_BYTES];
    let mut verify = vec![0; COPY_BUFFER_BYTES];
    let mut copied = 0;
    progress(0)?;
    ranges(source, record, member, |mut at, length| {
        let end = at + length;
        while at < end {
            let n = (end - at).min(buffer.len() as u64) as usize;
            io::read(source, at, &mut buffer[..n])?;
            if let Some(group) = group.as_deref_mut() {
                group.external_write(target, at, &buffer[..n])?;
            } else {
                io::write(target, at, &buffer[..n])?;
            }
            io::read(target, at, &mut verify[..n])?;
            if buffer[..n] != verify[..n] {
                let message = if let Some(group) = group.as_deref_mut() {
                    group.poisoned = true;
                    "replacement copy verification failed"
                } else {
                    "recovered copy verification failed"
                };
                return Err(Error::Corruption(message.into()));
            }
            at += n as u64;
            copied += n as u64;
            progress(copied)?;
        }
        Ok(())
    })?;
    Ok(copied)
}

// Stream allocation inventory, with one decoded page. Free extents and active cursor slack
// contain no readable acknowledged range and must not be materialized in a sparse target image.
fn ranges(
    source: &IoFile,
    record: &Record,
    member: &Member,
    mut visit: impl FnMut(u64, u64) -> Result<()>,
) -> Result<()> {
    if member.id != record.header.id
        || member.uuid != record.header.uuid
        || member.capacity != record.capacity
        || member.tail != record.tail
    {
        return Err(Error::Corruption(
            "replacement member bounds mismatch".into(),
        ));
    }
    visit(PAGE_BYTES as u64, INTENT_OFFSET - PAGE_BYTES as u64)?;
    visit(
        TARGET_OFFSET + PAGE_BYTES as u64,
        format::DATA_START - TARGET_OFFSET - PAGE_BYTES as u64,
    )?;
    let high = (record.tail - format::DATA_START).div_ceil(SEGMENT_BYTES);
    let mut cached = None;
    for segment in 0..high {
        let free = if segment < member.free_cursor {
            false
        } else {
            let ordinal = (segment / crate::space::BITS_PER_PAGE) as usize;
            if cached.as_ref().is_none_or(|(i, _)| *i != ordinal) {
                let mut p = [0; PAGE_BYTES];
                io::read(source, crate::space::offset(member.bank, ordinal)?, &mut p)?;
                if crate::space::verify(&p, member.id, member.bank, ordinal)? > record.generation {
                    return Err(Error::Corruption(
                        "replacement inventory epoch is newer than root".into(),
                    ));
                }
                cached = Some((ordinal, p));
            }
            crate::space::bit(
                &cached.as_ref().unwrap().1,
                segment % crate::space::BITS_PER_PAGE,
            )
        };
        if free {
            continue;
        }
        let base = format::DATA_START + segment * SEGMENT_BYTES;
        let mut end = (base + SEGMENT_BYTES).min(record.tail);
        for cursor in [&member.data, &member.metadata].into_iter().flatten() {
            if cursor.segment == segment {
                end = end.min(base + cursor.used as u64);
            }
        }
        visit(base, end - base)?;
    }
    Ok(())
}
fn io_error() -> Error {
    Error::Io(std::io::Error::other("injected replacement I/O failure"))
}
