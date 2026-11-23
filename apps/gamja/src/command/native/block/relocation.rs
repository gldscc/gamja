//! CLI for the native Block relocation management endpoint.
use super::*;
use crate::block_rpc::RelocationPeer;
use contracts::block::{Access, BlockAdmin, RelocationAction, RelocationRequest, RelocationState};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelocationClientConfig {
    shard: u32,
    source: RelocationPeer,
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
