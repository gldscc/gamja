//! Offline shard movement between exclusively owned Pools.
use super::*;

mod sectors;
use sectors::Sectors;

impl NativeBlockShard {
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
        let incoming = scope.sector(u64::MAX - 1);
        if proof.source_pool == self.store.id()
            || state.status != Status::Detached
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
        if self.shard != destination.shard || self.store.id() == destination.store.id() {
            return Err(Error::InvalidArgument(
                "block move requires distinct Pools with the same shard ID",
            ));
        }
        let successor = OwnerEpoch(
            owner_epoch
                .0
                .checked_add(1)
                .ok_or(Error::InvalidArgument("block owner epoch cannot advance"))?,
        );
        let scope = Scope::new(self.shard, volume)?;
        // Logical sector indexes are less than 2^64 / SECTOR_BYTES.
        let incoming = scope.sector(u64::MAX - 1);
        let outgoing = scope.sector(u64::MAX);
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

        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let mut state = self.load_state(tx.get(scope.key())?)?;
            if state.owner_epoch != owner_epoch
                || !matches!(state.status, Status::MovingOut | Status::Retired)
                || tx.get(&outgoing)?.as_deref() != Some(&target_id)
            {
                return Err(conflict("block source move proof changed"));
            }
            if state.status == Status::MovingOut {
                state.status = Status::Retired;
                tx.put(scope.key(), &state.encode())?;
            }
            Ok(())
        })?;
        boundary()?;
        destination.store.transaction_wait(WRITE_WAIT, |tx| {
            let mut state = destination.load_state(tx.get(scope.key())?)?;
            if state.owner_epoch != successor
                || state.status != Status::Staging
                || tx.get(&incoming)?.as_deref() != Some(&source_id)
            {
                return Err(conflict("block destination move proof changed"));
            }
            state.attachment = source.attachment;
            state.status = Status::Detached;
            tx.put(scope.key(), &state.encode())
        })?;
        Ok(successor)
    }
}

fn conflict(message: &'static str) -> Error {
    Error::Conflict(message.into())
}

#[cfg(test)]
mod tests;
