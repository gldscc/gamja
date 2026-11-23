//! Shard movement and its durable publication boundary.
use super::*;
use contracts::block::{BlockAdmin, BlockRouteOwner};

mod admin;
mod live;
mod sectors;
mod staging;
pub use admin::RelocationAdmin;
pub use live::CowRelocation;
use sectors::Sectors;

pub(super) const OUTGOING: u64 = u64::MAX;
const INCOMING: u64 = OUTGOING - 1;
const LIVE_COPY: u64 = INCOMING - 1;
const LIVE_ACTIVATION: u64 = LIVE_COPY - 1;

pub(super) fn revoke_live_activation(tx: &mut Transaction<'_>, scope: &Scope) -> Result<()> {
    let key = scope.sector(LIVE_ACTIVATION);
    if matches!(tx.get(&key)?.as_deref(), Some([0] | [1])) {
        tx.put(&key, &[2])?;
    }
    Ok(())
}

impl NativeBlockShard {
    fn relocation_epoch(&self, target: &dyn BlockAdmin, epoch: OwnerEpoch) -> Result<OwnerEpoch> {
        BlockRouteOwner {
            shard: self.shard,
            pool: self.store.id(),
            epoch,
        }
        .relocate_to(target.shard(), target.pool_id())
        .map(|target| target.epoch)
    }

    /// Move sparse sectors after the writer has flushed and detached. Both Pools must be
    /// exclusively open. An interruption can only be retried with the same two Pools.
    pub fn move_volume_to(
        &self,
        destination: &Self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
    ) -> Result<OwnerEpoch> {
        self.move_volume(destination, volume, owner_epoch, || Ok(()))
    }

    pub(super) fn check_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: contracts::block::Relocation,
    ) -> Result<()> {
        let scope = Scope::new(self.shard, volume)?;
        let view = self.store.snapshot()?;
        let state = self.load_state(view.get(scope.key())?)?;
        let incoming = scope.sector(INCOMING);
        let carried = state.status == Status::Attached
            && view.get(&scope.sector(LIVE_ACTIVATION))?.as_deref() == Some(&[1]);
        if proof.source_pool == self.store.id()
            || (state.status != Status::Detached && !carried)
            || state.owner_epoch != epoch
            || state.bytes != proof.bytes
            || state.attachment.generation != proof.writer_generation
            || view.get(&incoming)?.as_deref() != Some(proof.source_pool.as_slice())
        {
            return Err(conflict(
                "destination has no matching completed Block relocation",
            ));
        }
        Ok(())
    }

    fn move_volume(
        &self,
        destination: &Self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        mut boundary: impl FnMut() -> Result<()>,
    ) -> Result<OwnerEpoch> {
        let successor = self.relocation_epoch(destination, owner_epoch)?;
        let scope = Scope::new(self.shard, volume)?;
        // Logical sector indexes are less than 2^64 / SECTOR_BYTES.
        let incoming = scope.sector(INCOMING);
        let outgoing = scope.sector(OUTGOING);
        let source_id = self.store.id();
        let target_id = destination.store.id();
        let (first, second) = if source_id < target_id {
            (self, destination)
        } else {
            (destination, self)
        };
        let _first_gate = first.admin_gate()?;
        let _second_gate = second.admin_gate()?;
        let source = self.load_state(self.store.get(scope.key())?)?;
        if source.owner_epoch != owner_epoch
            || !matches!(
                source.status,
                Status::Detached | Status::MovingOut | Status::Retired
            )
        {
            return Err(conflict("block source is attached or its epoch changed"));
        }
        let recorded_target = self.store.get(&outgoing)?;
        if (source.status == Status::Detached && recorded_target.is_some())
            || (source.status != Status::Detached && recorded_target.as_deref() != Some(&target_id))
        {
            return Err(conflict("block source belongs to a different move"));
        }
        let batch = (destination.max_io_bytes() / SECTOR_BYTES).min(32);
        if batch == 0 {
            return Err(Error::ResourceExhausted("no Block copy budget".into()));
        }
        let new_target = destination.store.get(scope.key())?.is_none();
        if new_target {
            sectors::checkpoint(destination)?;
            if Sectors::open(destination, &scope, source.bytes)?.has_data()?
                || destination
                    .store
                    .scan(Some(scope.key()), 1)?
                    .entries
                    .first()
                    .is_some_and(|(key, _)| key.starts_with(scope.key()))
            {
                return Err(conflict(
                    "block destination has unowned sector or move records",
                ));
            }
        }
        let stage = destination.store.transaction_wait(WRITE_WAIT, |tx| {
            if let Some(value) = tx.get(scope.key())? {
                let target = destination.load_state(Some(value))?;
                if target.owner_epoch != successor
                    || target.bytes != source.bytes
                    || tx.get(&incoming)?.as_deref() != Some(&source_id)
                    || tx.get(&scope.sector(LIVE_COPY))?.is_some()
                {
                    return Err(conflict("block destination already has a different volume"));
                }
                return match target.status {
                    Status::Staging => Ok(true),
                    Status::Detached | Status::Attached if source.status == Status::Retired => {
                        Ok(false)
                    }
                    _ => Err(conflict(
                        "block destination has a different lifecycle state",
                    )),
                };
            }
            if source.status == Status::Retired {
                return Err(conflict("original staging destination is missing"));
            }
            let mut pending = State::new(successor, source.bytes, destination.uses_journal());
            pending.status = Status::Staging;
            tx.put(&incoming, &source_id)?;
            tx.put(scope.key(), &pending.encode())?;
            Ok(true)
        })?;
        if !stage {
            return Ok(successor);
        }
        if !new_target {
            sectors::checkpoint(destination)?;
        }
        if source.status == Status::Detached {
            self.store.transaction_wait(WRITE_WAIT, |tx| {
                let mut state = self.load_state(tx.get(scope.key())?)?;
                if state.encode() != source.encode() || tx.get(&outgoing)?.is_some() {
                    return Err(conflict("block source changed before fencing"));
                }
                state.status = Status::MovingOut;
                tx.put(&outgoing, &target_id)?;
                tx.put(scope.key(), &state.encode())
            })?;
        }

        sectors::checkpoint(self)?;
        if source.status != Status::Retired {
            sectors::copy(
                Sectors::open(self, &scope, source.bytes)?,
                Sectors::open(destination, &scope, source.bytes)?,
                batch,
                &mut boundary,
            )?;
        }
        sectors::verify(
            Sectors::open(self, &scope, source.bytes)?,
            Sectors::open(destination, &scope, source.bytes)?,
        )?;

        self.retire_donor(&scope, owner_epoch, target_id)?;
        boundary()?;
        destination.publish_relocation(&scope, successor, source_id, source.attachment, None)?;
        Ok(successor)
    }

    fn retire_donor(
        &self,
        scope: &Scope,
        owner_epoch: OwnerEpoch,
        target_id: [u8; 16],
    ) -> Result<()> {
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let mut state = self.load_state(tx.get(scope.key())?)?;
            if state.owner_epoch != owner_epoch
                || !matches!(state.status, Status::MovingOut | Status::Retired)
                || tx.get(&scope.sector(OUTGOING))?.as_deref() != Some(&target_id)
            {
                return Err(conflict("block source move proof changed"));
            }
            if state.status == Status::MovingOut {
                state.status = Status::Retired;
                tx.put(scope.key(), &state.encode())?;
            }
            Ok(())
        })
    }

    fn publish_relocation(
        &self,
        scope: &Scope,
        successor: OwnerEpoch,
        source_id: [u8; 16],
        attachment: Attachment,
        live_copy: Option<&[u8]>,
    ) -> Result<()> {
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let mut state = self.load_state(tx.get(scope.key())?)?;
            let copy_key = scope.sector(LIVE_COPY);
            if state.owner_epoch != successor
                || state.status != Status::Staging
                || tx.get(&scope.sector(INCOMING))?.as_deref() != Some(&source_id)
                || tx.get(&copy_key)?.as_deref() != live_copy
            {
                return Err(conflict("block destination move proof changed"));
            }
            if live_copy.is_some() {
                tx.delete(&copy_key)?;
                tx.put(&scope.sector(LIVE_ACTIVATION), &[0])?;
            }
            state.attachment = attachment;
            state.status = Status::Detached;
            tx.put(scope.key(), &state.encode())
        })
    }

    pub(super) fn activate_moved_writer(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: contracts::block::Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        self.validate_cow_relocation()?;
        attachment.validate()?;
        if proof.source_pool == [0; 16]
            || proof.source_pool == self.store.id()
            || proof.writer_generation != attachment.generation
        {
            return Err(Error::InvalidArgument(
                "invalid relocated Block writer proof",
            ));
        }
        let scope = Scope::new(self.shard, volume)?;
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let mut state = self.load_state(tx.get(scope.key())?)?;
            if state.owner_epoch != epoch
                || state.bytes != proof.bytes
                || state.attachment != attachment
                || tx.get(&scope.sector(INCOMING))?.as_deref() != Some(&proof.source_pool)
            {
                return Err(conflict(
                    "relocated Block writer does not match the destination",
                ));
            }
            let activation = scope.sector(LIVE_ACTIVATION);
            let phase = tx.get(&activation)?;
            match (state.status, phase.as_deref()) {
                (Status::Attached, Some([1])) => Ok(()),
                (Status::Detached, Some([0])) => {
                    state.status = Status::Attached;
                    tx.put(&activation, &[1])?;
                    tx.put(scope.key(), &state.encode())
                }
                _ => Err(conflict(
                    "relocated Block writer is unavailable or was revoked",
                )),
            }
        })
    }
}

fn conflict(message: &'static str) -> Error {
    Error::Conflict(message.into())
}

#[cfg(test)]
mod tests;
