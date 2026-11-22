use super::{PeerIdentity, ResponseBody, ServerState, limits, reply_error, work};
use crate::wire::{Decoder, Encoder, block};
use contracts::block::{BlockOwner, SECTOR_BYTES};
use hyper::{Request, Response, body::Incoming};
use model::io::trace::{self, Operation, Stage};
use model::{Error, Result};
use std::sync::Arc;

mod ready;
mod staging;
pub(super) use ready::ReadyLane;

pub(super) fn start_checkpoint(state: &ServerState) -> Option<tokio::task::JoinHandle<Result<()>>> {
    let super::Backend::Block(owner, _) = &state.backend else {
        return None;
    };
    // A background job leaves capacity for a new foreground request.
    let permit = state.workers.clone().try_acquire_owned().ok()?;
    if state.workers.available_permits() == 0 {
        return None;
    }
    let owner = owner.clone();
    Some(tokio::task::spawn_blocking(move || {
        let _permit = permit;
        model::io::with_class(model::io::Class::Background, || {
            owner.checkpoint_background()
        })
    }))
}

pub(super) fn checkpoint_result(
    job: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> Result<()> {
    match job.map_err(|_| Error::OutcomeUnknown("Block checkpoint worker stopped".into()))? {
        Err(Error::ResourceExhausted(_) | Error::Conflict(_)) => Ok(()),
        result => result,
    }
}

fn authorize(d: &mut Decoder<'_>, writer: [u8; 16]) -> Result<contracts::block::Access> {
    let access = block::decode(d)?;
    if access.attachment.writer != writer {
        return Err(Error::Unauthorized);
    }
    Ok(access)
}

fn writer(request: &Request<Incoming>, local: Option<[u8; 16]>) -> Result<[u8; 16]> {
    request
        .extensions()
        .get::<PeerIdentity>()
        .map(|p| p.0)
        .or(local)
        .ok_or(Error::Unauthorized)
}

pub(super) async fn admin(
    request: Request<Incoming>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(admin) = state.config.block_admin.as_ref().filter(|admin| {
        request
            .extensions()
            .get::<PeerIdentity>()
            .is_some_and(|peer| peer.0 == admin.identity)
    }) else {
        return reply_error(Error::Unauthorized);
    };
    let input_reserved = admin.input_reserved;
    let admin = admin.owner.clone();
    work::message(request.into_body(), state, move |bytes| {
        let (command, mut decoder) = Decoder::request(bytes)?;
        let volume = contracts::block::VolumeId(decoder.take(16)?.try_into().unwrap());
        volume.validate()?;
        let shard = contracts::routing::ShardId(decoder.u32()?);
        let epoch = contracts::routing::OwnerEpoch(decoder.u64()?);
        let pool: [u8; 16] = decoder.take(16)?.try_into().unwrap();
        if epoch.0 == 0 || shard != admin.shard() || pool != admin.pool_id() {
            return Err(Error::InvalidArgument(
                "Block administration scope does not match owner",
            ));
        }
        match command {
            block::RELOCATE => {
                let action = block::decode_action(&mut decoder)?;
                let id = decoder.take(16)?.try_into().unwrap();
                let target_pool = decoder.take(16)?.try_into().unwrap();
                let attachment = contracts::block::Attachment {
                    generation: decoder.u64()?,
                    writer: decoder.take(16)?.try_into().unwrap(),
                };
                attachment.validate()?;
                decoder.finish()?;
                let request = contracts::block::RelocationRequest {
                    id,
                    target_pool,
                    source: contracts::block::Access {
                        volume,
                        shard,
                        owner_epoch: epoch,
                        attachment,
                    },
                };
                let result = model::io::with_class(model::io::Class::Background, || {
                    admin.relocate(request, action)
                })?;
                let mut response = Encoder::response();
                block::encode_state(&mut response, result);
                return response.finish();
            }
            block::BEGIN_IMPORT
            | block::IMPORT_ROWS
            | block::IMPORT_BATCH
            | block::CHECK_IMPORT
            | block::PUBLISH_IMPORT => {
                let import = block::decode_import(&mut decoder, volume, epoch)?;
                let target = admin.import().ok_or(Error::InvalidArgument(
                    "owner does not support Block import",
                ))?;
                return model::io::with_class(model::io::Class::Background, || {
                    staging::dispatch(target, command, import, decoder, input_reserved)
                });
            }
            block::CREATE => {
                let capacity = decoder.u64()?;
                decoder.finish()?;
                admin.create(volume, epoch, capacity)?;
            }
            block::GRANT | block::REVOKE => {
                let attachment = contracts::block::Attachment {
                    generation: decoder.u64()?,
                    writer: decoder.take(16)?.try_into().unwrap(),
                };
                attachment.validate()?;
                decoder.finish()?;
                if command == block::GRANT {
                    admin.grant(volume, epoch, attachment)?;
                } else {
                    admin.revoke(volume, epoch, attachment)?;
                }
            }
            block::VERIFY_RELOCATION | block::ACTIVATE_RELOCATION => {
                let proof = contracts::block::Relocation {
                    source_pool: decoder.take(16)?.try_into().unwrap(),
                    bytes: decoder.u64()?,
                    writer_generation: decoder.u64()?,
                };
                if command == block::ACTIVATE_RELOCATION {
                    let attachment = contracts::block::Attachment {
                        generation: proof.writer_generation,
                        writer: decoder.take(16)?.try_into().unwrap(),
                    };
                    decoder.finish()?;
                    admin.activate_relocation(volume, epoch, proof, attachment)?;
                } else {
                    decoder.finish()?;
                    admin.verify_relocation(volume, epoch, proof)?;
                }
            }
            block::DELETE => {
                decoder.finish()?;
                admin.delete(volume, epoch)?;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown Block administration command",
                ));
            }
        }
        Encoder::response().finish()
    })
    .await
}

pub(super) async fn call(
    request: Request<Incoming>,
    owner: Arc<dyn BlockOwner>,
    local: Option<[u8; 16]>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let writer = match writer(&request, local) {
        Ok(writer) => writer,
        Err(e) => return reply_error(e),
    };
    let maximum = owner
        .max_io_bytes()
        .min(block::WIRE_LIMIT)
        .min(state.config.max_stream_bytes.min(usize::MAX as u64) as usize);
    let checkpoint = state.block_checkpoint.clone();
    let ready_owner = state.block_ready.as_ref().map(|_| owner.clone());
    let dispatch = move |bytes: Vec<u8>| {
        let (command, mut d) = Decoder::request(&bytes)?;
        if trace::enabled()
            && let Some(trace) = trace::current()
        {
            trace.set_operation(match command {
                block::WRITE | block::WRITE_AND_FLUSH => Operation::Write,
                block::FLUSH => Operation::Flush,
                _ => Operation::Other,
            });
        }
        let mut response = Encoder::response();
        if command == block::LIMIT {
            d.finish()?;
            response.u32(maximum as u32);
            return response.finish().map(|bytes| (bytes, None));
        }
        let access = authorize(&mut d, writer)?;
        if command == block::FLUSH {
            d.finish()?;
            owner.flush(access)?;
        } else {
            let offset = d.u64()?;
            let length = d.u32()? as usize;
            block::bounds(offset, length, maximum)?;
            match command {
                block::WRITE | block::WRITE_AND_FLUSH => {
                    let data = d.take(length)?;
                    d.finish()?;
                    if length == SECTOR_BYTES && owner.coalesces_sector_writes() {
                        let at = bytes.len() - length;
                        let data = bytes::Bytes::from(bytes).slice(at..);
                        if command == block::WRITE_AND_FLUSH {
                            owner.write_buffered_and_flush(access, offset, data)?;
                        } else {
                            owner.write_buffered(access, offset, data)?;
                        }
                    } else if command == block::WRITE_AND_FLUSH {
                        owner.write_and_flush(access, offset, data)?;
                    } else {
                        owner.write(access, offset, data)?;
                    }
                }
                block::DISCARD => {
                    d.finish()?;
                    owner.discard(access, offset, length)?;
                }
                _ => return Err(Error::InvalidArgument("unknown block RPC command")),
            }
        }
        let wake = checkpoint.filter(|_| owner.background_checkpoint_due());
        response.finish().map(|bytes| (bytes, wake))
    };
    let share = state.config.share_ready_execution;
    let (mut prepared, bytes) = match work::prepare_message(request.into_body(), state, share).await
    {
        Ok(message) => message,
        Err(error) => return reply_error(error),
    };
    if let (Some(lane), Some(owner)) = (&state.block_ready, ready_owner) {
        match ready_sector(&bytes, writer, maximum, lane.accepts_plain_write()) {
            Ok(Some(sector)) => {
                let execution = share.then(|| prepared.execution_ticket(state).unwrap());
                return lane
                    .submit(
                        owner,
                        state.block_checkpoint.clone(),
                        prepared,
                        bytes,
                        sector,
                        execution,
                    )
                    .await;
            }
            Ok(None) => {}
            Err(error) => return work::observed_reply(reply_error(error), prepared.trace()),
        }
    }
    if share && let Err(error) = prepared.start(state).await {
        return work::observed_reply(reply_error(error), prepared.trace());
    }
    work::run_message_then(
        prepared,
        move || dispatch(bytes),
        |result| {
            let (bytes, wake) = result?;
            if let Some(checkpoint) = wake {
                checkpoint.notify_one();
            }
            Ok(bytes)
        },
    )
    .await
}

fn ready_sector(
    bytes: &[u8],
    writer: [u8; 16],
    maximum: usize,
    plain_write: bool,
) -> Result<Option<(contracts::block::Access, u64)>> {
    let (command, mut d) = Decoder::request(bytes)?;
    if !(command == block::WRITE_AND_FLUSH || (plain_write && command == block::WRITE)) {
        return Ok(None);
    }
    let access = authorize(&mut d, writer)?;
    let offset = d.u64()?;
    let length = d.u32()? as usize;
    if length != SECTOR_BYTES {
        return Ok(None);
    }
    block::bounds(offset, length, maximum)?;
    d.take(length)?;
    d.finish()?;
    Ok(Some((access, offset)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        block::{Access, Attachment, VolumeId},
        routing::{OwnerEpoch, ShardId},
    };

    #[test]
    fn only_writer_time_pairing_accepts_a_plain_write() -> Result<()> {
        let writer = [7; 16];
        let access = Access {
            volume: VolumeId([8; 16]),
            shard: ShardId(0),
            owner_epoch: OwnerEpoch(1),
            attachment: Attachment {
                generation: 1,
                writer,
            },
        };
        let frame = |command| {
            let mut encoded = Encoder::request(command);
            block::encode(&mut encoded, access);
            if command != block::FLUSH {
                encoded.u64(0);
                encoded.u32(SECTOR_BYTES as u32);
                encoded.fixed(&[1; SECTOR_BYTES]);
            }
            encoded.finish()
        };
        let plain = frame(block::WRITE)?;
        assert_eq!(ready_sector(&plain, writer, SECTOR_BYTES, false)?, None);
        assert_eq!(
            ready_sector(&plain, writer, SECTOR_BYTES, true)?,
            Some((access, 0))
        );
        assert!(matches!(
            ready_sector(&plain, [5; 16], SECTOR_BYTES, true),
            Err(Error::Unauthorized)
        ));
        let combined = frame(block::WRITE_AND_FLUSH)?;
        assert_eq!(
            ready_sector(&combined, writer, SECTOR_BYTES, false)?,
            Some((access, 0))
        );
        assert_eq!(
            ready_sector(&frame(block::FLUSH)?, writer, SECTOR_BYTES, true)?,
            None
        );
        Ok(())
    }
}

pub(super) async fn read(
    request: Request<Incoming>,
    owner: Arc<dyn BlockOwner>,
    local: Option<[u8; 16]>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let writer = match writer(&request, local) {
        Ok(writer) => writer,
        Err(e) => return reply_error(e),
    };
    let mut permit = match work::admit(state, 128).await {
        Ok(permit) => permit,
        Err(e) => return reply_error(e),
    };
    // A read has only an authorization envelope, offset and count.
    let bytes = match limits::body(request.into_body(), 128, state.config.request_timeout).await {
        Ok(bytes) => bytes,
        Err(e) => return reply_error(e),
    };
    if let Some(trace) = &permit.trace {
        trace.set_operation(Operation::Read);
        trace.mark(Stage::BodyReady);
    }
    let parsed = (|| {
        let (command, mut d) = Decoder::request(&bytes)?;
        if command != block::READ {
            return Err(Error::InvalidArgument("invalid block read command"));
        }
        let access = authorize(&mut d, writer)?;
        let offset = d.u64()?;
        let length = d.u32()? as usize;
        d.finish()?;
        let limit = owner
            .max_io_bytes()
            .min(block::WIRE_LIMIT)
            .min(state.config.max_stream_bytes.min(usize::MAX as u64) as usize);
        block::bounds(offset, length, limit)?;
        Ok((access, offset, length))
    })();
    let (access, offset, length) = match parsed {
        Ok(parsed) => parsed,
        Err(e) => return reply_error(e),
    };
    // Each data frame contains at most the requested range, even when the
    // channel can hold two frames and the producer is constructing a third.
    let frame_payload = length.min(crate::wire::FRAME_BYTES);
    let framed = 3 * frame_payload.max(crate::wire::MAX_ERROR + 8);
    if let Err(error) = permit.extend(state, length + framed + 128) {
        return reply_error(error);
    }
    if let Err(error) = permit.start(state).await {
        return reply_error(error);
    }
    if length <= crate::wire::FRAME_BYTES {
        return work::single_frame_stream(permit, length, move |output| {
            owner.read(access, offset, output)
        });
    }
    work::stream(permit, length as u64, move |output| {
        let mut bytes = vec![0; length];
        owner.read(access, offset, &mut bytes)?;
        output.write_all(&bytes)?;
        Ok(())
    })
}
