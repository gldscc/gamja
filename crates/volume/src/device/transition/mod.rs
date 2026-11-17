//! Drain-only physical replacement. Copy, fence source, activate target; never activate two owners.
use super::*;
use crate::format::transition::{INTENT_OFFSET, Record, TARGET_OFFSET};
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
        let record = Record {
            source: source_name,
            phase: 1,
            header: self.devices[index].header.clone(),
            nonce: uuid()?,
            generation: self.generation(),
            capacity: self.devices[index].capacity,
            tail: self.committed.members[index].tail,
            root_digest: *blake3::hash(&self.committed.encode()?).as_bytes(),
        };
        let target = if let Some(capacity) = image_capacity {
            if path.as_ref().exists() {
                Physical::open(path.as_ref())?
            } else {
                Physical::create_image(path.as_ref(), capacity)?
            }
        } else {
            Physical::open(path.as_ref())?
        };
        if target.capacity < record.capacity || target.image != image_capacity.is_some() {
            return Err(Error::InvalidArgument(
                "replacement target type/capacity mismatch",
            ));
        }
        let mut prior = [0; PAGE_BYTES];
        io::read(&target.file, TARGET_OFFSET, &mut prior)?;
        let retry = Record::decode(&prior).is_ok_and(|r| {
            r.phase == 1
                && r.header.group == record.header.group
                && r.header.uuid == record.header.uuid
                && r.header.id == id
        });
        if !retry {
            let mut p = [0; PAGE_BYTES];
            for at in (0..format::DATA_START).step_by(PAGE_BYTES) {
                io::read(&target.file, at, &mut p)?;
                if p.iter().any(|b| *b != 0) {
                    return Err(Error::Conflict(
                        "replacement target control area is not blank".into(),
                    ));
                }
            }
        }
        self.external_write(&target.file, TARGET_OFFSET, &record.encode())?;
        self.external_write(&target.file, 0, &record.encode())?;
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
        let mut retired = record.clone();
        retired.phase = 2;
        self.write_page(index, INTENT_OFFSET, &retired.encode())?;
        self.flush(index)?;
        self.write_page(index, 0, &retired.encode())?;
        self.flush(index)?;
        self.external_write(&target.file, 0, &record.target_header().encode())?;
        self.external_sync(&target.file)?;
        let old = std::mem::replace(&mut self.devices[index].physical, target);
        self.devices[index].header = record.target_header();
        self.devices[index].cache = Mutex::new(HeaderEntries::default());
        let inventory = Arc::new(crate::space::BankCache::default());
        for device in &mut self.devices {
            device.inventory = inventory.clone();
        }
        let generation = self.commit(self.root())?;
        let mut ready = record;
        ready.phase = 3;
        self.write_page(index, TARGET_OFFSET, &ready.encode())?;
        self.flush(index)?;
        Ok(ReplacementStats {
            copied_bytes: copied,
            generation,
            source: old.path,
            target: self.devices[index].physical.path.clone(),
        })
    }
    pub(super) fn external_write(&mut self, file: &File, offset: u64, bytes: &[u8]) -> Result<()> {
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
    pub(super) fn external_sync(&mut self, file: &File) -> Result<()> {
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
        source: &File,
        target: &File,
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
        let mut buffer = vec![0; COPY_BUFFER_BYTES];
        let mut verify = vec![0; COPY_BUFFER_BYTES];
        let mut copied = 0;
        progress(0, total)?;
        ranges(source, record, member, |mut at, length| {
            let end = at + length;
            while at < end {
                let n = (end - at).min(buffer.len() as u64) as usize;
                io::read(source, at, &mut buffer[..n])?;
                self.external_write(target, at, &buffer[..n])?;
                io::read(target, at, &mut verify[..n])?;
                if buffer[..n] != verify[..n] {
                    self.poisoned = true;
                    return Err(Error::Corruption(
                        "replacement copy verification failed".into(),
                    ));
                }
                at += n as u64;
                copied += n as u64;
                progress(copied, total)?;
            }
            Ok(())
        })?;
        Ok(copied)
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
        if pending.phase != 1 || target.capacity < pending.capacity {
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
        if retired.phase != 2
            || !pending.same_transfer(&retired)
            || root.generation != pending.generation
            || blake3::hash(&root.encode()?).as_bytes() != &pending.root_digest
        {
            return Err(Error::Conflict(
                "replacement recovery identity/root mismatch".into(),
            ));
        }
        let mut buffer = vec![0; COPY_BUFFER_BYTES];
        let mut verify = vec![0; COPY_BUFFER_BYTES];
        let member = root
            .members
            .iter()
            .find(|m| m.id == pending.header.id)
            .ok_or(Error::Corruption("replacement member missing".into()))?;
        ranges(&source.file, &pending, member, |mut at, length| {
            let end = at + length;
            while at < end {
                let n = (end - at).min(buffer.len() as u64) as usize;
                io::read(&source.file, at, &mut buffer[..n])?;
                io::write(&target.file, at, &buffer[..n])?;
                io::read(&target.file, at, &mut verify[..n])?;
                if buffer[..n] != verify[..n] {
                    return Err(Error::Corruption(
                        "recovered copy verification failed".into(),
                    ));
                }
                at += n as u64;
            }
            Ok(())
        })?;
        target.file.sync_all()?;
        io::write(&source.file, 0, &retired.encode())?;
        source.file.sync_all()?;
        io::write(&target.file, 0, &pending.target_header().encode())?;
        target.file.sync_all()?;
        let mut ready = pending;
        ready.phase = 3;
        io::write(&target.file, TARGET_OFFSET, &ready.encode())?;
        target.file.sync_all()?;
        Ok(true)
    }
}
// Stream allocation inventory, with one decoded page. Free extents and active cursor slack
// contain no readable acknowledged range and must not be materialized in a sparse target image.
fn ranges(
    source: &File,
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
