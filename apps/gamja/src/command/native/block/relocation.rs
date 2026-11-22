//! Source owner management for one in-progress online relocation.
use super::*;
use contracts::block::{
    Access, BlockAdmin, BlockImport, Relocation, RelocationAction, RelocationRequest,
    RelocationState,
};
use pool::block::CowRelocation;
use std::sync::Mutex;
use std::time::Instant;
use transport::{BlockAdminClient, ClientConfig};

const PREPARED_IDLE: Duration = Duration::from_secs(600);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PeerConfig {
    address: SocketAddr,
    pool: String,
    token_file: PathBuf,
    ca_file: PathBuf,
    certificate_file: PathBuf,
    key_file: PathBuf,
}

impl PeerConfig {
    fn connect(&self, shard: ShardId) -> Result<BlockAdminClient> {
        let settings = crate::block_rpc::settings(self.address, &self.token_file)?;
        BlockAdminClient::with_tls(
            ClientConfig::new(self.address, settings.token),
            shard,
            identity(&self.pool)?,
            &read_pem(&self.ca_file)?,
            &read_pem(&self.certificate_file)?,
            &read_pem(&self.key_file)?,
        )
    }
}

pub(super) struct SourceAdmin {
    owner: Arc<NativeBlockShard>,
    target: Arc<dyn BlockImport>,
    active: Mutex<Option<Session>>,
}

enum Session {
    Prepared {
        request: RelocationRequest,
        copy: Box<CowRelocation<'static>>,
        since: Instant,
    },
    Published(RelocationRequest, OwnerEpoch),
}

impl SourceAdmin {
    pub(super) fn new(owner: Arc<NativeBlockShard>, target: &PeerConfig) -> Result<Self> {
        let target = Arc::new(target.connect(owner.shard())?);
        if owner.pool_id() == target.pool_id() {
            return Err(Error::InvalidArgument(
                "Block relocation target is the source Pool",
            ));
        }
        Ok(Self {
            owner,
            target,
            active: Mutex::new(None),
        })
    }

    pub(super) fn expire_idle(&self) {
        if let Ok(mut active) = self.active.try_lock()
            && matches!(&*active, Some(Session::Prepared { since, .. }) if since.elapsed() >= PREPARED_IDLE)
        {
            *active = None;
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
            || request.source.shard != self.owner.shard()
        {
            return Err(Error::InvalidArgument(
                "Block relocation does not match this source or target",
            ));
        }
        let mut active = self
            .active
            .try_lock()
            .map_err(|_| Error::ResourceExhausted("Block relocation is busy".into()))?;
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

impl BlockAdmin for SourceAdmin {
    fn shard(&self) -> ShardId {
        self.owner.shard()
    }
    fn pool_id(&self) -> [u8; 16] {
        self.owner.pool_id()
    }
    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.owner.create(volume, epoch, bytes)
    }
    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.owner.grant(volume, epoch, attachment)
    }
    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.owner.revoke(volume, epoch, attachment)
    }
    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.owner.delete(volume, epoch)
    }
    fn verify_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
    ) -> Result<()> {
        self.owner.verify_relocation(volume, epoch, proof)
    }
    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        self.owner
            .activate_relocation(volume, epoch, proof, attachment)
    }
    fn import(&self) -> Option<&dyn BlockImport> {
        self.owner.import()
    }
    fn relocate(
        &self,
        request: RelocationRequest,
        action: RelocationAction,
    ) -> Result<RelocationState> {
        self.advance(request, action)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelocationClientConfig {
    shard: u32,
    source: PeerConfig,
}

pub(super) fn command(path: &Path, args: &[OsString]) -> Result<()> {
    let [
        action,
        request_id,
        volume,
        epoch,
        generation,
        writer,
        target_pool,
    ] = args
    else {
        return Err(Error::InvalidArgument(USAGE));
    };
    let credentials = bounded_file(path, MAX_CONFIG_BYTES)?;
    let config: RelocationClientConfig = toml::from_str(
        std::str::from_utf8(&credentials)
            .map_err(|_| Error::InvalidArgument("Block client configuration must be UTF-8"))?,
    )
    .map_err(|_| Error::InvalidArgument("invalid Block relocation client configuration"))?;
    let action = match text(action)? {
        "prepare" => RelocationAction::Prepare,
        "catch-up" => RelocationAction::CatchUp,
        "finish" => RelocationAction::Finish,
        "status" => RelocationAction::Status,
        "abort" => RelocationAction::Abort,
        _ => return Err(Error::InvalidArgument("invalid Block relocation action")),
    };
    let shard = ShardId(config.shard);
    let request = RelocationRequest {
        id: identity(text(request_id)?)?,
        source: Access {
            volume: VolumeId(identity(text(volume)?)?),
            shard,
            owner_epoch: OwnerEpoch(number(epoch)?),
            attachment: Attachment {
                generation: number(generation)?,
                writer: identity(text(writer)?)?,
            },
        },
        target_pool: identity(text(target_pool)?)?,
    };
    let state = config.source.connect(shard)?.relocate(request, action)?;
    match state {
        RelocationState::Idle => println!("idle"),
        RelocationState::Prepared => println!("prepared"),
        RelocationState::Published(epoch) => println!("published {}", epoch.0),
    }
    Ok(())
}
