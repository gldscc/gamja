use super::super::{Config, Shared, compound, operations::Handle, pair};
use super::{
    Completed, Counters, Held, MAX_RECORDS, WRITE_BYTES, commit, handle_inode, lock_state,
    original, receive,
};
use crate::rpc;
use bytes::Bytes;
use std::{io, net::IpAddr, sync::atomic::Ordering};

pub(super) fn coordinate(
    input: &mut impl receive::Input,
    first: &[u8],
    first_digest: [u8; 32],
    capacity: usize,
    peer: IpAddr,
    shared: &Shared,
) -> io::Result<Option<Completed>> {
    if shared.config.max_io_bytes as usize != WRITE_BYTES {
        return Ok(None);
    }
    let Some(first_write) = pair::shape::parse(first, &shared.config) else {
        if first.len() >= WRITE_BYTES {
            shared
                .batches
                .first_shape_rejections
                .fetch_add(1, Ordering::Relaxed);
        }
        return Ok(None);
    };
    match input.has_write(WRITE_BYTES)? {
        receive::Marker::Missing => {
            shared
                .batches
                .lookahead_marker_missing
                .fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        receive::Marker::Invalid => {
            shared
                .batches
                .lookahead_marker_invalid
                .fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }
        receive::Marker::Present => {}
    }
    let Some(inode) = handle_inode(first_write.handle) else {
        return Ok(None);
    };
    let Some(Ok(limit)) = shared.fs.write_batch_limit(inode) else {
        shared
            .batches
            .batch_limit_unavailable
            .fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    };
    if limit <= 2 {
        shared
            .batches
            .batch_limit_pair_only
            .fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    }
    let Some(Ok(first_lease)) = capacity
        .checked_add(receive::RECORD_OVERHEAD)
        .and_then(|bytes| shared.fs.reserve_write_buffer(inode, bytes))
    else {
        shared.batches.refused.fetch_add(1, Ordering::Relaxed);
        shared.batches.fallback.fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    };
    let mut credits = Default::default();
    let result = prepare(
        input,
        PrepareRequest {
            first: FirstWrite {
                frame: first,
                parsed: first_write,
                digest: first_digest,
                inode,
            },
            limit: limit.min(MAX_RECORDS),
            peer,
            shared,
        },
        &mut credits,
    );
    Ok(Some(Completed {
        result,
        first_lease,
        credits,
    }))
}

struct FirstWrite<'a> {
    frame: &'a [u8],
    parsed: pair::shape::Write<'a>,
    digest: [u8; 32],
    inode: u64,
}

struct PrepareRequest<'a> {
    first: FirstWrite<'a>,
    limit: usize,
    peer: IpAddr,
    shared: &'a Shared,
}

struct PreflightPreview {
    available: Option<io::Result<receive::Available>>,
    digest: Option<[u8; 32]>,
}

impl PreflightPreview {
    fn capture(available: io::Result<receive::Available>, batches: &Counters) -> Self {
        let digest = match &available {
            Ok(receive::Available::Frame(frame)) => {
                batches.preflight_ready.fetch_add(1, Ordering::Relaxed);
                Some(*blake3::hash(frame.body()).as_bytes())
            }
            _ => None,
        };
        Self {
            available: Some(available),
            digest,
        }
    }

    fn take_or_preview(
        &mut self,
        input: &mut impl receive::Input,
        inode: u64,
        shared: &Shared,
    ) -> io::Result<receive::Available> {
        self.available
            .take()
            .unwrap_or_else(|| input.preview(inode, shared))
    }

    fn take_or_hash_digest(&mut self, body: &[u8]) -> [u8; 32] {
        self.digest
            .take()
            .unwrap_or_else(|| *blake3::hash(body).as_bytes())
    }

    fn discard(&mut self) {
        drop(self.available.take());
        self.digest = None;
    }
}

struct FollowerContext<'a, 'b, F> {
    first_write: &'b pair::shape::Write<'b>,
    inode: u64,
    limit: usize,
    shared: &'a Shared,
    state: &'b mut crate::state::State,
    preflight: &'b mut PreflightPreview,
    credits: &'b mut [Option<contracts::admission::Credit>; MAX_RECORDS - 1],
    is_replay: &'b mut F,
}

fn prepare(
    input: &mut impl receive::Input,
    request: PrepareRequest<'_>,
    credits: &mut [Option<contracts::admission::Credit>; MAX_RECORDS - 1],
) -> io::Result<Vec<Bytes>> {
    let PrepareRequest {
        first:
            FirstWrite {
                frame: first,
                parsed: first_write,
                digest: first_digest,
                inode,
            },
        limit,
        peer,
        shared,
    } = request;
    // Only this connection reads the socket. Keep the first preview unconsumed,
    // and defer its result until the first RPC has passed replay and state checks.
    let mut preflight = PreflightPreview::capture(input.preview(inode, shared), &shared.batches);
    let execute = shared.replays.exclusive()?;
    if let Some(cached) = execute.lookup(peer, first_digest)? {
        preflight.discard();
        return Ok(vec![cached]);
    }
    let mut state = lock_state(shared)?;
    if let Some(early) = validate_first_batch_entry(&first_write, shared, &mut state) {
        preflight.discard();
        execute.remember(peer, [(first_digest, early.clone())])?;
        return Ok(vec![early]);
    }
    let handle = match early_or_validate_handle(first, &first_write, shared, &mut state) {
        Ok(handle) => handle,
        Err(reply) => {
            preflight.discard();
            execute.remember(peer, [(first_digest, reply.clone())])?;
            shared.batches.fallback.fetch_add(1, Ordering::Relaxed);
            return Ok(vec![reply]);
        }
    };
    let mut is_replay = |digest| execute.contains(peer, &[digest]);
    let held = collect_followers(
        input,
        FollowerContext {
            first_write: &first_write,
            inode,
            limit,
            shared,
            state: &mut state,
            preflight: &mut preflight,
            credits,
            is_replay: &mut is_replay,
        },
    )?;
    let parsed = parse_batch_writes(first_write, &held, &shared.config)?;
    let (replies, state) = commit::execute_and_reply(first, handle, &held, &parsed, shared, state)?;
    execute.remember(
        peer,
        std::iter::once(first_digest)
            .chain(held.iter().map(|r| r.digest))
            .zip(replies.iter().cloned()),
    )?;
    drop(state);
    drop(parsed);
    drop(held);
    Ok(replies)
}

fn validate_first_batch_entry(
    first_write: &pair::shape::Write<'_>,
    shared: &Shared,
    state: &mut crate::state::State,
) -> Option<Bytes> {
    let Err(error) = state
        .ensure_serving()
        .and_then(|_| state.expire_if_due(shared.fs.as_ref()))
    else {
        return None;
    };
    shared
        .batches
        .first_state_rejections
        .fetch_add(1, Ordering::Relaxed);
    Some(Bytes::from(rpc::accepted(
        first_write.xid,
        0,
        &compound::response(error.0, first_write.tag, 0, &[]),
    )))
}

fn early_or_validate_handle(
    first: &[u8],
    first_write: &pair::shape::Write<'_>,
    shared: &Shared,
    state: &mut crate::state::State,
) -> std::result::Result<Handle, Bytes> {
    match pair::validate(first_write, shared, state) {
        Ok(handle) => Ok(handle),
        Err(_) => {
            shared
                .batches
                .first_state_rejections
                .fetch_add(1, Ordering::Relaxed);
            Err(Bytes::from(original(first, shared, state)))
        }
    }
}

fn collect_followers<'a, F>(
    input: &mut impl receive::Input,
    mut ctx: FollowerContext<'a, '_, F>,
) -> io::Result<Vec<Held<'a>>>
where
    F: FnMut([u8; 32]) -> io::Result<bool>,
{
    let mut held = Vec::<Held<'_>>::with_capacity(ctx.limit - 1);
    while held.len() + 1 < ctx.limit {
        let preview = ctx.preflight.take_or_preview(input, ctx.inode, ctx.shared);
        let Some(mut frame) = next_follower_frame(preview?, &ctx.shared.batches) else {
            break;
        };
        let Some(request) = ctx.shared.enter()? else {
            break;
        };
        let Some(follower) = accept_follower(&frame, &held, &mut ctx)? else {
            break;
        };
        input.consume(&mut frame)?;
        ctx.credits[held.len()] = frame.credit.take();
        held.push(Held {
            frame,
            _request: request,
            offset: follower.offset,
            xid: follower.xid,
            digest: follower.digest,
            handle: follower.handle,
        });
    }
    Ok(held)
}

fn next_follower_frame(
    available: receive::Available,
    batches: &Counters,
) -> Option<receive::Frame> {
    match available {
        receive::Available::MarkerMissing => {
            batches
                .preview_marker_missing
                .fetch_add(1, Ordering::Relaxed);
            None
        }
        receive::Available::MarkerInvalid => {
            batches
                .preview_marker_invalid
                .fetch_add(1, Ordering::Relaxed);
            None
        }
        receive::Available::BodyShort => {
            batches.preview_body_short.fetch_add(1, Ordering::Relaxed);
            None
        }
        receive::Available::CreditRefused => {
            batches
                .follower_credit_refusals
                .fetch_add(1, Ordering::Relaxed);
            None
        }
        receive::Available::Refused => {
            batches
                .preview_buffer_refusals
                .fetch_add(1, Ordering::Relaxed);
            batches.refused.fetch_add(1, Ordering::Relaxed);
            None
        }
        receive::Available::Frame(frame) => Some(frame),
    }
}

struct AcceptedFollower {
    handle: Handle,
    offset: u64,
    xid: u32,
    digest: [u8; 32],
}

fn accept_follower<F>(
    frame: &receive::Frame,
    held: &[Held<'_>],
    ctx: &mut FollowerContext<'_, '_, F>,
) -> io::Result<Option<AcceptedFollower>>
where
    F: FnMut([u8; 32]) -> io::Result<bool>,
{
    let accepted = pair::shape::parse(frame.body(), &ctx.shared.config).and_then(|candidate| {
        let same_principal = candidate.principal.uid == ctx.first_write.principal.uid
            && candidate.principal.gid == ctx.first_write.principal.gid
            && candidate.principal.groups == ctx.first_write.principal.groups;
        let candidate_inode = handle_inode(candidate.handle)?;
        let separate = |other_inode: u64, offset: u64| {
            // Eligible records each address one aligned 64 KiB block.
            other_inode != candidate_inode || offset != candidate.offset
        };
        if !same_principal
            || (candidate.handle != ctx.first_write.handle
                && (!ctx.shared.config.cross_inode_write_groups
                    || candidate_inode == ctx.inode
                    || !ctx.shared.fs.can_group_writes(ctx.inode, candidate_inode)))
            || candidate.xid == ctx.first_write.xid
            || !separate(ctx.inode, ctx.first_write.offset)
            || held
                .iter()
                .any(|r| r.xid == candidate.xid || !separate(r.handle.0, r.offset))
        {
            return None;
        }
        let digest = ctx.preflight.take_or_hash_digest(frame.body());
        Some((candidate, digest))
    });
    let Some((candidate, digest)) = accepted else {
        ctx.shared
            .batches
            .follower_shape_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    };
    if (ctx.is_replay)(digest)? {
        ctx.shared
            .batches
            .follower_shape_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    }
    let Ok(candidate_handle) = pair::validate(&candidate, ctx.shared, ctx.state) else {
        ctx.shared
            .batches
            .follower_state_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    };
    Ok(Some(AcceptedFollower {
        handle: candidate_handle,
        offset: candidate.offset,
        xid: candidate.xid,
        digest,
    }))
}

fn parse_batch_writes<'a>(
    first_write: pair::shape::Write<'a>,
    held: &'a [Held<'a>],
    config: &Config,
) -> io::Result<Vec<pair::shape::Write<'a>>> {
    let mut parsed = Vec::with_capacity(1 + held.len());
    parsed.push(first_write);
    for record in held {
        let Some(write) = pair::shape::parse(record.frame.body(), config) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid batch record",
            ));
        };
        parsed.push(write);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_preview_consumes_cached_digest_once_and_discard_clears_state() {
        let batches = Counters::default();
        let mut preview =
            PreflightPreview::capture(Ok(receive::Available::MarkerMissing), &batches);
        assert!(preview.available.is_some());
        assert!(preview.digest.is_none());
        assert_eq!(batches.snapshot().preflight_ready, 0);

        let body = b"follower-record";
        let expected = *blake3::hash(body).as_bytes();
        assert_eq!(preview.take_or_hash_digest(body), expected);

        let cached = [0x5a; 32];
        preview.digest = Some(cached);
        assert_eq!(preview.take_or_hash_digest(body), cached);
        assert_eq!(preview.take_or_hash_digest(body), expected);

        preview.digest = Some(cached);
        preview.discard();
        assert!(preview.available.is_none());
        assert!(preview.digest.is_none());
    }
}
