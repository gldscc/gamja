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
        FirstWrite {
            frame: first,
            parsed: first_write,
            digest: first_digest,
            inode,
        },
        limit.min(MAX_RECORDS),
        peer,
        shared,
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

fn prepare(
    input: &mut impl receive::Input,
    first: FirstWrite<'_>,
    limit: usize,
    peer: IpAddr,
    shared: &Shared,
    credits: &mut [Option<contracts::admission::Credit>; MAX_RECORDS - 1],
) -> io::Result<Vec<Bytes>> {
    let FirstWrite {
        frame: first,
        parsed: first_write,
        digest: first_digest,
        inode,
    } = first;
    // Only this connection reads the socket. Keep the first preview unconsumed,
    // and defer its result until the first RPC has passed replay and state checks.
    let mut preflight = Some(input.preview(inode, shared));
    let mut preflight_digest = preflight_hash(&preflight, &shared.batches);
    let execute = shared.replays.exclusive()?;
    if let Some(cached) = execute.lookup(peer, first_digest)? {
        drop(preflight.take());
        return Ok(vec![cached]);
    }
    let mut state = lock_state(shared)?;
    if let Some(early) = validate_first_batch_entry(&first_write, shared, &mut state) {
        drop(preflight.take());
        execute.remember(peer, [(first_digest, early.clone())])?;
        return Ok(vec![early]);
    }
    let handle = match early_or_validate_handle(first, &first_write, shared, &mut state) {
        Ok(handle) => handle,
        Err(reply) => {
            drop(preflight.take());
            execute.remember(peer, [(first_digest, reply.clone())])?;
            shared.batches.fallback.fetch_add(1, Ordering::Relaxed);
            return Ok(vec![reply]);
        }
    };
    let held = collect_followers(
        input,
        &first_write,
        inode,
        limit,
        shared,
        &mut state,
        &mut preflight,
        &mut preflight_digest,
        credits,
        &mut |digest| execute.contains(peer, &[digest]),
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

fn preflight_hash(
    preflight: &Option<io::Result<receive::Available>>,
    batches: &Counters,
) -> Option<[u8; 32]> {
    match preflight {
        Some(Ok(receive::Available::Frame(frame))) => {
            batches.preflight_ready.fetch_add(1, Ordering::Relaxed);
            Some(*blake3::hash(frame.body()).as_bytes())
        }
        _ => None,
    }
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

#[allow(clippy::too_many_arguments)]
fn collect_followers<'a>(
    input: &mut impl receive::Input,
    first_write: &pair::shape::Write<'_>,
    inode: u64,
    limit: usize,
    shared: &'a Shared,
    state: &mut crate::state::State,
    preflight: &mut Option<io::Result<receive::Available>>,
    preflight_digest: &mut Option<[u8; 32]>,
    credits: &mut [Option<contracts::admission::Credit>; MAX_RECORDS - 1],
    is_replay: &mut impl FnMut([u8; 32]) -> io::Result<bool>,
) -> io::Result<Vec<Held<'a>>> {
    let mut held = Vec::<Held<'_>>::with_capacity(limit - 1);
    while held.len() + 1 < limit {
        let preview = preflight
            .take()
            .unwrap_or_else(|| input.preview(inode, shared));
        let Some(mut frame) = next_follower_frame(preview?, &shared.batches) else {
            break;
        };
        let Some(request) = shared.enter()? else {
            break;
        };
        let Some(follower) = accept_follower(
            &frame,
            first_write,
            inode,
            &held,
            shared,
            state,
            preflight_digest,
            is_replay,
        )?
        else {
            break;
        };
        input.consume(&mut frame)?;
        credits[held.len()] = frame.credit.take();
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

#[allow(clippy::too_many_arguments)]
fn accept_follower(
    frame: &receive::Frame,
    first_write: &pair::shape::Write<'_>,
    inode: u64,
    held: &[Held<'_>],
    shared: &Shared,
    state: &mut crate::state::State,
    preflight_digest: &mut Option<[u8; 32]>,
    is_replay: &mut impl FnMut([u8; 32]) -> io::Result<bool>,
) -> io::Result<Option<AcceptedFollower>> {
    let accepted = pair::shape::parse(frame.body(), &shared.config).and_then(|candidate| {
        let same_principal = candidate.principal.uid == first_write.principal.uid
            && candidate.principal.gid == first_write.principal.gid
            && candidate.principal.groups == first_write.principal.groups;
        let candidate_inode = handle_inode(candidate.handle)?;
        let separate = |other_inode: u64, offset: u64| {
            // Eligible records each address one aligned 64 KiB block.
            other_inode != candidate_inode || offset != candidate.offset
        };
        if !same_principal
            || (candidate.handle != first_write.handle
                && (!shared.config.cross_inode_write_groups
                    || candidate_inode == inode
                    || !shared.fs.can_group_writes(inode, candidate_inode)))
            || candidate.xid == first_write.xid
            || !separate(inode, first_write.offset)
            || held
                .iter()
                .any(|r| r.xid == candidate.xid || !separate(r.handle.0, r.offset))
        {
            return None;
        }
        let digest = preflight_digest
            .take()
            .unwrap_or_else(|| *blake3::hash(frame.body()).as_bytes());
        Some((candidate, digest))
    });
    let Some((candidate, digest)) = accepted else {
        shared
            .batches
            .follower_shape_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    };
    if is_replay(digest)? {
        shared
            .batches
            .follower_shape_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    }
    let Ok(candidate_handle) = pair::validate(&candidate, shared, state) else {
        shared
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
