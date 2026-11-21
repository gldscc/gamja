//! An unpublished intake owns a physical tail independently of the approval writer.
use super::{
    Append, BUFFER_CHARGE, INTAKE_BIT, Kind, MAX_MUTATION_BYTES, MemoryLease, Permit,
    PublishedRecord, SLOTS, Segments, Shard, Store, corrupt, frames,
};
use crate::{Error, Result, SEGMENT_BYTES};
use std::sync::{Arc, atomic::Ordering};

pub(super) struct IntakeLease {
    segments: Arc<Segments>,
    _admission: Permit,
    _memory: MemoryLease,
}

impl Drop for IntakeLease {
    fn drop(&mut self) {
        self.segments.intake_busy.store(false, Ordering::Release);
    }
}

/// A single bounded, unpublished body. It can move between existing storage workers.
pub struct Intake {
    owner: u64,
    store: Arc<Store>,
    file: Option<Arc<crate::device::IoFile>>,
    offset: u64,
    reserved_tail: u64,
    bytes: u64,
    maximum: u64,
    lease: IntakeLease,
}

/// The complete data extent is stable and can move to the approval writer.
pub struct SealedIntake(Intake);

impl Shard {
    /// Reserve room for the body and its final descriptor without opening a payload file.
    /// No sequence is issued until the caller is ready to certify a completed body.
    pub fn try_intake(&self, maximum: usize) -> Result<Option<Intake>> {
        let Some(segments) = self
            .segments
            .as_ref()
            .filter(|_| self.frame_verifier.is_some())
        else {
            return Ok(None);
        };
        if maximum == 0
            || maximum
                > self
                    .store
                    .limits()
                    .max_transfer_bytes
                    .saturating_add(32 * 1024)
        {
            return Err(Error::InvalidArgument(
                "journal intake exceeds its transfer limit",
            ));
        }
        self.healthy()?;
        let memory = self.store.reserve_memory(size_of::<Intake>() + 512)?;
        let admission = self.store.admit(Kind::Intake)?;
        if segments
            .intake_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(None);
        }
        let lease = IntakeLease {
            segments: segments.clone(),
            _admission: admission,
            _memory: memory,
        };
        let tails = self.state()?.committed.tails;
        let maximum = maximum as u64;
        let offset = Segments::position(tails[1], maximum)?;
        if offset
            .checked_add(maximum)
            .is_none_or(|end| !self.identity.fits([tails[0], end]))
        {
            return Err(Error::ResourceExhausted(
                "shard intake capacity exhausted".into(),
            ));
        }
        Ok(Some(Intake {
            owner: self.owner,
            store: self.store.clone(),
            file: None,
            offset: offset | INTAKE_BIT,
            reserved_tail: tails[1],
            bytes: 0,
            maximum,
            lease,
        }))
    }

    /// Take the approval writer for an already stable extent.
    /// The application must have finished its input checks before publishing.
    pub fn append_intake(&self, SealedIntake(intake): SealedIntake) -> Result<Append<'_>> {
        if intake.owner != self.owner {
            return Err(Error::InvalidArgument(
                "intake belongs to another shard owner",
            ));
        }
        let permit = self.store.admit(Kind::Journal)?;
        let memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let reply_memory = self
            .store
            .reserve_memory(MAX_MUTATION_BYTES + size_of::<PublishedRecord>())?;
        let writer = self.lock_writer()?;
        let cursor = {
            let state = self.state()?;
            if state.committed.sequence - state.checkpointed.sequence >= SLOTS {
                return Err(Error::ResourceExhausted(
                    "shard journal needs a checkpoint".into(),
                ));
            }
            state.committed
        };
        if cursor.tails[1] != intake.reserved_tail {
            return Err(corrupt(
                "intake tail changed while its owner held the reservation",
            ));
        }
        let end = (intake.offset & !INTAKE_BIT).checked_add(intake.bytes);
        if end.is_none_or(|end| !self.identity.fits([cursor.tails[0], end])) {
            return Err(Error::ResourceExhausted(
                "shard intake capacity exhausted".into(),
            ));
        }
        Ok(Append {
            shard: self,
            cursor,
            _writer: writer,
            offset: intake.offset,
            segment: intake.file,
            bytes: intake.bytes,
            hash: [0; 32],
            framed: true,
            joinable: false,
            payload_stable: true,
            reply_memory,
            _permit: permit,
            _memory: memory,
            _intake: Some(intake.lease),
        })
    }
}

impl Intake {
    /// Write prepared frames in place while the namespace decision is still pending.
    pub fn push_frames<'a>(
        &mut self,
        frames: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> Result<()> {
        let _permit = self.store.admit(Kind::Journal)?;
        let _memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        let bytes = frames
            .clone()
            .try_fold(0u64, |n, frame| n.checked_add(frame.len() as u64))
            .ok_or(Error::InvalidArgument("journal intake length overflow"))?;
        if self
            .bytes
            .checked_add(bytes)
            .is_none_or(|end| end > self.store.limits().max_transfer_bytes as u64)
        {
            return Err(Error::InvalidArgument(
                "journal intake exceeds its transfer limit",
            ));
        }
        self.write_parts(frames, bytes)
    }

    /// Attach the final descriptor and stabilize the extent without the approval writer.
    pub fn seal(mut self, descriptor: &[u8]) -> Result<SealedIntake> {
        if descriptor.is_empty() || descriptor.len() > 32 * 1024 {
            return Err(Error::InvalidArgument(
                "intake descriptor outside its transfer limit",
            ));
        }
        let _permit = self.store.admit(Kind::Journal)?;
        let _memory = self.store.reserve_memory(BUFFER_CHARGE)?;
        self.write_parts(std::iter::once(descriptor), descriptor.len() as u64)?;
        self.file
            .as_ref()
            .expect("descriptor opened intake file")
            .sync_data()?;
        Ok(SealedIntake(self))
    }

    fn write_parts<'a>(
        &mut self,
        frames: impl Iterator<Item = &'a [u8]>,
        bytes: u64,
    ) -> Result<()> {
        let end = self
            .bytes
            .checked_add(bytes)
            .filter(|&end| end <= self.maximum)
            .ok_or(Error::InvalidArgument(
                "journal intake exceeds its reservation",
            ))?;
        if bytes == 0 {
            return Ok(());
        }
        let file = match &self.file {
            Some(file) => file,
            None => self
                .file
                .insert(self.lease.segments.append_file(self.offset)?),
        };
        frames::write(file, self.offset % SEGMENT_BYTES + self.bytes, frames)?;
        self.bytes = end;
        Ok(())
    }
}
