//! In-memory coordination of the existing durable Block move protocol.
use super::*;
use contracts::block::{
    BlockImport, Relocation, RelocationAction, RelocationRequest, RelocationState,
};
use std::{
    sync::{
        Mutex, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const PREPARED_IDLE: Duration = Duration::from_secs(600);

enum Source {
    Direct(Arc<NativeBlockShard>),
    Shared(Arc<crate::approval::Block>),
}

impl Source {
    fn as_admin(&self) -> &dyn BlockAdmin {
        match self {
            Self::Direct(owner) => owner.as_ref(),
            Self::Shared(owner) => owner.as_ref(),
        }
    }

    fn completed_cow_relocation(
        &self,
        target: &dyn BlockImport,
        access: Access,
    ) -> Result<Option<OwnerEpoch>> {
        match self {
            Self::Direct(owner) => owner.completed_cow_relocation(target, access),
            Self::Shared(owner) => {
                owner.runtime().require_healthy()?;
                owner.native().completed_cow_relocation(target, access)
            }
        }
    }

    fn prepare_owned_cow_relocation(
        &self,
        target: Arc<dyn BlockImport>,
        access: Access,
    ) -> Result<CowRelocation<'static>> {
        match self {
            Self::Direct(owner) => owner.prepare_owned_cow_relocation(target, access),
            Self::Shared(owner) => owner.prepare_owned_cow_relocation(target, access),
        }
    }
}

pub struct RelocationAdmin {
    owner: Source,
    target: Arc<dyn BlockImport>,
    active: Mutex<Option<Session>>,
    draining: AtomicBool,
}

enum Session {
    Prepared {
        request: RelocationRequest,
        copy: Box<CowRelocation<'static>>,
        since: Instant,
    },
    Published(RelocationRequest, OwnerEpoch),
}

impl RelocationAdmin {
    pub fn new(owner: Arc<NativeBlockShard>, target: Arc<dyn BlockImport>) -> Result<Self> {
        if owner.pool_id() == target.pool_id() {
            return Err(Error::InvalidArgument(
                "Block relocation target is the source Pool",
            ));
        }
        Ok(Self {
            owner: Source::Direct(owner),
            target,
            active: Mutex::new(None),
            draining: AtomicBool::new(false),
        })
    }

    pub fn new_shared(
        owner: Arc<crate::approval::Block>,
        target: Arc<dyn BlockImport>,
    ) -> Result<Self> {
        if owner.pool_id() == target.pool_id() {
            return Err(Error::InvalidArgument(
                "Block relocation target is the source Pool",
            ));
        }
        Ok(Self {
            owner: Source::Shared(owner),
            target,
            active: Mutex::new(None),
            draining: AtomicBool::new(false),
        })
    }

    pub fn expire_idle(&self) {
        if let Ok(mut active) = self.active.try_lock()
            && matches!(&*active, Some(Session::Prepared { since, .. }) if since.elapsed() >= PREPARED_IDLE)
        {
            *active = None;
        }
    }

    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::Release);
    }

    /// Clear the prepared snapshot only when the current administration call has exited.
    /// The caller closes admission with begin_drain before polling.
    pub fn try_quiesce(&self) -> Result<bool> {
        match self.active.try_lock() {
            Ok(mut active) => {
                *active = None;
                Ok(true)
            }
            Err(TryLockError::WouldBlock) => Ok(false),
            Err(TryLockError::Poisoned(_)) => Err(Error::Corruption(
                "Block relocation state is poisoned".into(),
            )),
        }
    }

    fn advance(
        &self,
        request: RelocationRequest,
        action: RelocationAction,
    ) -> Result<RelocationState> {
        use RelocationAction::*;
        if request.id == [0; 16]
            || request.target_pool != self.target.pool_id()
            || request.source.shard != self.owner.as_admin().shard()
        {
            return Err(Error::InvalidArgument(
                "Block relocation does not match this source or target",
            ));
        }
        let mut active = self
            .active
            .try_lock()
            .map_err(|_| Error::ResourceExhausted("Block relocation is busy".into()))?;
        if self.draining.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted(
                "Block relocation is draining".into(),
            ));
        }
        match active.as_ref() {
            Some(Session::Prepared {
                request: current, ..
            }) if current != &request => {
                return Err(Error::Conflict(
                    "a different Block relocation is prepared".into(),
                ));
            }
            Some(Session::Prepared { .. }) if matches!(action, Prepare | Status) => {
                return Ok(RelocationState::Prepared);
            }
            Some(Session::Published(current, epoch)) if current == &request => {
                return Ok(RelocationState::Published(*epoch));
            }
            _ => {}
        }
        // After a lost or interrupted pass, reconcile committed target rows with a
        // fresh checkpoint under a new import revision, as Prepare already does.
        let action = if action == CatchUp && active.is_none() {
            Prepare
        } else {
            action
        };
        match action {
            Prepare | Status => {
                if let Some(epoch) = self
                    .owner
                    .completed_cow_relocation(&*self.target, request.source)?
                {
                    *active = Some(Session::Published(request, epoch));
                    return Ok(RelocationState::Published(epoch));
                }
                if action == Status {
                    return Ok(RelocationState::Idle);
                }
                let copy = self
                    .owner
                    .prepare_owned_cow_relocation(self.target.clone(), request.source)?;
                *active = Some(Session::Prepared {
                    request,
                    copy: Box::new(copy),
                    since: Instant::now(),
                });
                Ok(RelocationState::Prepared)
            }
            CatchUp | Finish | Abort => {
                let Some(Session::Prepared { copy, .. }) = active.as_ref() else {
                    return Err(Error::Conflict(
                        "prepare this Block relocation first".into(),
                    ));
                };
                if action == Abort {
                    copy.check_abort()?;
                    *active = None;
                    return Ok(RelocationState::Idle);
                }
                let Some(Session::Prepared { copy, .. }) = active.take() else {
                    unreachable!("validated prepared session");
                };
                match action {
                    CatchUp => {
                        let copy = copy.catch_up()?;
                        *active = Some(Session::Prepared {
                            request,
                            copy: Box::new(copy),
                            since: Instant::now(),
                        });
                        Ok(RelocationState::Prepared)
                    }
                    Finish => {
                        let epoch = copy.finish()?;
                        *active = Some(Session::Published(request, epoch));
                        Ok(RelocationState::Published(epoch))
                    }
                    _ => unreachable!("only prepared session operations reach this branch"),
                }
            }
        }
    }
}

impl BlockAdmin for RelocationAdmin {
    fn shard(&self) -> ShardId {
        self.owner.as_admin().shard()
    }
    fn pool_id(&self) -> [u8; 16] {
        self.owner.as_admin().pool_id()
    }
    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.owner.as_admin().create(volume, epoch, bytes)
    }
    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.owner.as_admin().grant(volume, epoch, attachment)
    }
    fn supports_attachment_capacity_recovery(&self) -> bool {
        self.owner
            .as_admin()
            .supports_attachment_capacity_recovery()
    }
    fn recover_attachment_capacity(&self) -> Result<()> {
        self.owner.as_admin().recover_attachment_capacity()
    }
    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.owner.as_admin().revoke(volume, epoch, attachment)
    }
    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.owner.as_admin().delete(volume, epoch)
    }
    fn verify_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
    ) -> Result<()> {
        self.owner
            .as_admin()
            .verify_relocation(volume, epoch, proof)
    }
    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        self.owner
            .as_admin()
            .activate_relocation(volume, epoch, proof, attachment)
    }
    fn import(&self) -> Option<&dyn BlockImport> {
        self.owner.as_admin().import()
    }
    fn relocate(
        &self,
        request: RelocationRequest,
        action: RelocationAction,
    ) -> Result<RelocationState> {
        self.advance(request, action)
    }
}
