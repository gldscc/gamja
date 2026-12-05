//! Volume CRUD, attachment grant/revoke fencing, and owner retirement transitions.

use super::{
    Attachment, Error, NativeBlockShard, OwnerEpoch, Result, SECTOR_BYTES, Scope, State, Status,
    Transaction, VolumeId, WRITE_WAIT, WriterTransition, migration,
};

impl NativeBlockShard {
    /// Register logical capacity on this owner. Physical reservation belongs to the caller.
    pub fn create_volume(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        bytes: u64,
    ) -> Result<()> {
        if owner_epoch.0 == 0 || bytes == 0 || !bytes.is_multiple_of(SECTOR_BYTES as u64) {
            return Err(Error::InvalidArgument(
                "invalid block shard size or owner epoch".into(),
            ));
        }
        let scope = Scope::new(self.shard, volume)?;
        let _guard = self.volume_locks.write(volume);
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            if let Some(value) = tx.get(scope.key())? {
                let state = self.load_state(Some(value))?;
                state.check_owner(owner_epoch)?;
                return if state.bytes == bytes {
                    Ok(())
                } else {
                    Err(Error::Conflict(
                        "block shard capacity already registered".into(),
                    ))
                };
            }
            tx.put(scope.key(), &State::new(owner_epoch, bytes).encode())
        })
    }

    /// Idempotent grant for this shard. Every relevant previous grant must be fenced first.
    pub fn attach(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        attachment: Attachment,
    ) -> Result<()> {
        attachment.validate()?;
        self.change_state(
            volume,
            owner_epoch,
            WriterTransition::Attach,
            |state, scope, tx| {
                if state.status == Status::Attached && state.attachment == attachment {
                    return Ok(false);
                }
                if state.status == Status::Attached
                    || attachment.generation <= state.attachment.generation
                {
                    return Err(Error::Conflict("block attachment is live or stale".into()));
                }
                state.status = Status::Attached;
                state.attachment = attachment;
                migration::revoke_live_activation(tx, scope)?;
                Ok(true)
            },
        )
    }

    /// The fence and all writes share the same durable writer boundary.
    pub fn detach(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        attachment: Attachment,
    ) -> Result<()> {
        attachment.validate()?;
        let _guard = self.volume_locks.write(volume);
        self.detach_locked(volume, owner_epoch, attachment)
    }

    pub(super) fn detach_locked(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        attachment: Attachment,
    ) -> Result<()> {
        self.change_state_locked(
            volume,
            owner_epoch,
            WriterTransition::Revoke,
            |state, scope, tx| {
                if state.attachment != attachment {
                    return Err(Error::Unauthorized);
                }
                migration::revoke_live_activation(tx, scope)?;
                if state.status == Status::Detached {
                    return Ok(false);
                }
                state.status = Status::Detached;
                Ok(true)
            },
        )
    }

    /// Permanently revoke this local owner after detaching its writer.
    pub fn retire_volume(&self, volume: VolumeId, owner_epoch: OwnerEpoch) -> Result<()> {
        let scope = Scope::new(self.shard, volume)?;
        let _guard = self.volume_locks.write(volume);
        self.retire_locked(&scope, owner_epoch, false)
    }

    pub(super) fn retire_locked(
        &self,
        scope: &Scope,
        owner_epoch: OwnerEpoch,
        deleting: bool,
    ) -> Result<()> {
        self.store.transaction_wait(WRITE_WAIT, |tx| {
            let mut state = self.load_state(tx.get(scope.key())?)?;
            if deleting && tx.get(&scope.sector(migration::OUTGOING))?.is_some() {
                return Err(Error::Conflict("Block move source must be retained".into()));
            }
            if state.owner_epoch != owner_epoch
                || !matches!(state.status, Status::Detached | Status::Retired)
            {
                return Err(Error::Conflict(
                    "block owner epoch is stale or attached".into(),
                ));
            }
            if state.status == Status::Retired {
                return Ok(());
            }
            state.status = Status::Retired;
            tx.put(scope.key(), &state.encode())
        })
    }

    pub(super) fn change_state(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        transition: WriterTransition,
        update: impl FnOnce(&mut State, &Scope, &mut Transaction<'_>) -> Result<bool>,
    ) -> Result<()> {
        let _guard = self.volume_locks.write(volume);
        self.change_state_locked(volume, owner_epoch, transition, update)
    }

    pub(super) fn change_state_locked(
        &self,
        volume: VolumeId,
        owner_epoch: OwnerEpoch,
        transition: WriterTransition,
        update: impl FnOnce(&mut State, &Scope, &mut Transaction<'_>) -> Result<bool>,
    ) -> Result<()> {
        let scope = Scope::new(self.shard, volume)?;
        let change = |tx: &mut Transaction<'_>| {
            let mut state = self.load_state(tx.get(scope.key())?)?;
            state.check_owner(owner_epoch)?;
            if update(&mut state, &scope, tx)? {
                tx.put(scope.key(), &state.encode())?;
            }
            Ok(())
        };
        match transition {
            WriterTransition::Attach => self.store.transaction_wait(WRITE_WAIT, change),
            WriterTransition::Revoke => self
                .store
                .transaction_writer_revocation_wait(WRITE_WAIT, change),
        }
    }
}
