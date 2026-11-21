//! Native-only opportunistic groups: up to four 64 KiB writes (one 256 KiB codec quantum).
//! This increases the service quantum, not the configured connection, I/O or Store limits.
mod receive;
use super::{Request, Shared, compound, pair};
use crate::{
    filesystem::{WriteGroupError, WriteGroupResult},
    rpc,
    wire::*,
};
use std::{
    io,
    net::{IpAddr, TcpStream},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

const MAX_RECORDS: usize = 4;
pub(super) const WRITE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchStats {
    pub groups_committed: u64,
    pub cross_inode_groups_committed: u64,
    pub write_requests_committed: u64,
    pub max_records: u64,
    pub groups_failed: u64,
    pub buffer_refusals: u64,
    pub fallbacks: u64,
    pub state_unlocked_groups: u64,
    pub backend_ns_total: u64,
    pub backend_ns_max: u64,
    pub state_reacquire_ns_total: u64,
    pub state_reacquire_ns_max: u64,
    pub lookahead_marker_missing: u64,
    pub lookahead_marker_invalid: u64,
    pub preview_marker_missing: u64,
    pub preview_marker_invalid: u64,
    pub preview_body_short: u64,
    pub preview_buffer_refusals: u64,
    pub batch_limit_unavailable: u64,
    pub batch_limit_pair_only: u64,
    pub follower_credit_refusals: u64,
    pub first_shape_rejections: u64,
    pub first_state_rejections: u64,
    pub follower_shape_rejections: u64,
    pub follower_state_rejections: u64,
    pub preflight_ready: u64,
    pub lock_timing_samples: u64,
    pub replay_wait_ns_total: u64,
    pub replay_hold_ns_total: u64,
    pub state_wait_ns_total: u64,
}
#[derive(Default)]
pub(super) struct Counters {
    committed: AtomicU64,
    cross_inode: AtomicU64,
    requests: AtomicU64,
    maximum: AtomicU64,
    failed: AtomicU64,
    refused: AtomicU64,
    fallback: AtomicU64,
    unlocked: AtomicU64,
    backend_total: AtomicU64,
    backend_max: AtomicU64,
    reacquire_total: AtomicU64,
    reacquire_max: AtomicU64,
    lookahead_marker_missing: AtomicU64,
    lookahead_marker_invalid: AtomicU64,
    preview_marker_missing: AtomicU64,
    preview_marker_invalid: AtomicU64,
    preview_body_short: AtomicU64,
    preview_buffer_refusals: AtomicU64,
    batch_limit_unavailable: AtomicU64,
    batch_limit_pair_only: AtomicU64,
    follower_credit_refusals: AtomicU64,
    first_shape_rejections: AtomicU64,
    first_state_rejections: AtomicU64,
    follower_shape_rejections: AtomicU64,
    follower_state_rejections: AtomicU64,
    preflight_ready: AtomicU64,
    lock_timing_samples: AtomicU64,
    replay_wait_ns: AtomicU64,
    replay_hold_ns: AtomicU64,
    state_wait_ns: AtomicU64,
}
impl Counters {
    pub(super) fn snapshot(&self) -> BatchStats {
        BatchStats {
            groups_committed: self.committed.load(Ordering::Relaxed),
            cross_inode_groups_committed: self.cross_inode.load(Ordering::Relaxed),
            write_requests_committed: self.requests.load(Ordering::Relaxed),
            max_records: self.maximum.load(Ordering::Relaxed),
            groups_failed: self.failed.load(Ordering::Relaxed),
            buffer_refusals: self.refused.load(Ordering::Relaxed),
            fallbacks: self.fallback.load(Ordering::Relaxed),
            state_unlocked_groups: self.unlocked.load(Ordering::Relaxed),
            backend_ns_total: self.backend_total.load(Ordering::Relaxed),
            backend_ns_max: self.backend_max.load(Ordering::Relaxed),
            state_reacquire_ns_total: self.reacquire_total.load(Ordering::Relaxed),
            state_reacquire_ns_max: self.reacquire_max.load(Ordering::Relaxed),
            lookahead_marker_missing: self.lookahead_marker_missing.load(Ordering::Relaxed),
            lookahead_marker_invalid: self.lookahead_marker_invalid.load(Ordering::Relaxed),
            preview_marker_missing: self.preview_marker_missing.load(Ordering::Relaxed),
            preview_marker_invalid: self.preview_marker_invalid.load(Ordering::Relaxed),
            preview_body_short: self.preview_body_short.load(Ordering::Relaxed),
            preview_buffer_refusals: self.preview_buffer_refusals.load(Ordering::Relaxed),
            batch_limit_unavailable: self.batch_limit_unavailable.load(Ordering::Relaxed),
            batch_limit_pair_only: self.batch_limit_pair_only.load(Ordering::Relaxed),
            follower_credit_refusals: self.follower_credit_refusals.load(Ordering::Relaxed),
            first_shape_rejections: self.first_shape_rejections.load(Ordering::Relaxed),
            first_state_rejections: self.first_state_rejections.load(Ordering::Relaxed),
            follower_shape_rejections: self.follower_shape_rejections.load(Ordering::Relaxed),
            follower_state_rejections: self.follower_state_rejections.load(Ordering::Relaxed),
            preflight_ready: self.preflight_ready.load(Ordering::Relaxed),
            lock_timing_samples: self.lock_timing_samples.load(Ordering::Relaxed),
            replay_wait_ns_total: self.replay_wait_ns.load(Ordering::Relaxed),
            replay_hold_ns_total: self.replay_hold_ns.load(Ordering::Relaxed),
            state_wait_ns_total: self.state_wait_ns.load(Ordering::Relaxed),
        }
    }
}
pub(super) struct Completed {
    result: io::Result<Vec<Vec<u8>>>,
    first_lease: Box<dyn Send>,
    credits: [Option<contracts::admission::Credit>; MAX_RECORDS - 1],
}
impl Completed {
    pub(super) fn send(
        mut self,
        first: Vec<u8>,
        request: Request<'_>,
        stream: &mut TcpStream,
    ) -> io::Result<()> {
        let _credits = std::mem::take(&mut self.credits);
        for reply in self.finish(first, request)? {
            rpc::write_record(stream, &reply)?;
        }
        Ok(())
    }

    pub(super) fn finish(self, first: Vec<u8>, request: Request<'_>) -> io::Result<Vec<Vec<u8>>> {
        // Release the actual allocation before its charge, and both before sender/freeze readiness.
        drop(first);
        drop(self.first_lease);
        drop(request);
        self.result
    }
}
struct Held<'a> {
    frame: receive::Frame,
    _request: Request<'a>,
    offset: u64,
    xid: u32,
    digest: [u8; 32],
    handle: super::operations::Handle,
}

struct ReplayHold<'a> {
    started: Instant,
    total: &'a AtomicU64,
}
impl Drop for ReplayHold<'_> {
    fn drop(&mut self) {
        record_elapsed(self.total, self.started);
    }
}

fn record_elapsed(total: &AtomicU64, started: Instant) {
    total.fetch_add(
        started.elapsed().as_nanos().min(u64::MAX as u128) as u64,
        Ordering::Relaxed,
    );
}

fn timing_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var_os("GAMJA_IO_NFS_BATCH_TIMING").is_some_and(|value| value == "1")
    })
}

pub(super) fn dispatch(
    stream: &mut TcpStream,
    first: &[u8],
    first_digest: [u8; 32],
    capacity: usize,
    peer: IpAddr,
    shared: &Shared,
) -> io::Result<Option<Completed>> {
    coordinate(
        &mut receive::Socket(stream),
        first,
        first_digest,
        capacity,
        peer,
        shared,
    )
}
fn original(bytes: &[u8], shared: &Shared, state: &mut crate::state::State) -> Vec<u8> {
    let call = rpc::decode(bytes, shared.config.root_squash).expect("validated batch RPC");
    rpc::accepted(
        call.xid,
        0,
        &compound::run(
            call.body,
            &call.principal,
            state,
            shared.fs.as_ref(),
            &shared.config,
        ),
    )
}
fn coordinate(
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
    let inode = u64::from_be_bytes(first_write.handle[..8].try_into().unwrap());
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
    let wait = shared.config.journal_admission_wait();
    let Some(Ok(first_lease)) = capacity
        .checked_add(receive::RECORD_OVERHEAD)
        .and_then(|bytes| shared.fs.reserve_group_write_buffer(inode, bytes, wait))
    else {
        shared.batches.refused.fetch_add(1, Ordering::Relaxed);
        shared.batches.fallback.fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    };
    let mut credits = Default::default();
    let result = prepare(
        input,
        first,
        first_write,
        first_digest,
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
fn prepare(
    input: &mut impl receive::Input,
    first: &[u8],
    first_write: pair::shape::Write<'_>,
    first_digest: [u8; 32],
    limit: usize,
    peer: IpAddr,
    shared: &Shared,
    credits: &mut [Option<contracts::admission::Credit>; MAX_RECORDS - 1],
) -> io::Result<Vec<Vec<u8>>> {
    let inode = u64::from_be_bytes(first_write.handle[..8].try_into().unwrap());
    // Only this connection reads the socket. Keep the first preview unconsumed,
    // and defer its result until the first RPC has passed replay and state checks.
    let mut preflight = Some(input.preview(inode, shared));
    let mut preflight_digest = match &preflight {
        Some(Ok(receive::Available::Frame(frame))) => {
            shared
                .batches
                .preflight_ready
                .fetch_add(1, Ordering::Relaxed);
            Some(*blake3::hash(frame.body()).as_bytes())
        }
        _ => None,
    };
    let replay_wait = timing_enabled().then(Instant::now);
    let replay_hold;
    let execute = shared.replays.exclusive()?;
    replay_hold = replay_wait.map(|started| {
        record_elapsed(&shared.batches.replay_wait_ns, started);
        shared
            .batches
            .lock_timing_samples
            .fetch_add(1, Ordering::Relaxed);
        ReplayHold {
            started: Instant::now(),
            total: &shared.batches.replay_hold_ns,
        }
    });
    if let Some(cached) = execute.lookup(peer, first_digest)? {
        drop(preflight.take());
        return Ok(vec![cached]);
    }
    let state_wait = replay_hold.as_ref().map(|_| Instant::now());
    let mut state = shared
        .state
        .lock()
        .map_err(|_| io::Error::other("NFS state poisoned"))?;
    if let Some(started) = state_wait {
        record_elapsed(&shared.batches.state_wait_ns, started);
    }
    if let Err(error) = state
        .ensure_serving()
        .and_then(|_| state.expire_if_due(shared.fs.as_ref()))
    {
        drop(preflight.take());
        shared
            .batches
            .first_state_rejections
            .fetch_add(1, Ordering::Relaxed);
        let reply = rpc::accepted(
            first_write.xid,
            0,
            &compound::response(error.0, first_write.tag, 0, &[]),
        );
        execute.remember(peer, [(first_digest, reply.as_slice())])?;
        return Ok(vec![reply]);
    }
    let handle = match pair::validate(&first_write, shared, &mut state) {
        Ok(handle) => handle,
        Err(_) => {
            drop(preflight.take());
            shared
                .batches
                .first_state_rejections
                .fetch_add(1, Ordering::Relaxed);
            let reply = original(first, shared, &mut state);
            execute.remember(peer, [(first_digest, reply.as_slice())])?;
            shared.batches.fallback.fetch_add(1, Ordering::Relaxed);
            return Ok(vec![reply]);
        }
    };
    let mut held = Vec::<Held<'_>>::with_capacity(limit - 1);
    while held.len() + 1 < limit {
        let preview = preflight
            .take()
            .unwrap_or_else(|| input.preview(inode, shared));
        let mut frame = match preview? {
            receive::Available::MarkerMissing => {
                shared
                    .batches
                    .preview_marker_missing
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
            receive::Available::MarkerInvalid => {
                shared
                    .batches
                    .preview_marker_invalid
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
            receive::Available::BodyShort => {
                shared
                    .batches
                    .preview_body_short
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
            receive::Available::CreditRefused => {
                shared
                    .batches
                    .follower_credit_refusals
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
            receive::Available::Refused => {
                shared
                    .batches
                    .preview_buffer_refusals
                    .fetch_add(1, Ordering::Relaxed);
                shared.batches.refused.fetch_add(1, Ordering::Relaxed);
                break;
            }
            receive::Available::Frame(frame) => frame,
        };
        let Some(request) = shared.enter()? else {
            break;
        };
        let accepted = {
            let candidate = pair::shape::parse(frame.body(), &shared.config);
            candidate.and_then(|candidate| {
                let same_principal = candidate.principal.uid == first_write.principal.uid
                    && candidate.principal.gid == first_write.principal.gid
                    && candidate.principal.groups == first_write.principal.groups;
                let candidate_inode = u64::from_be_bytes(candidate.handle[..8].try_into().unwrap());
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
            })
        };
        let Some((candidate, digest)) = accepted else {
            shared
                .batches
                .follower_shape_rejections
                .fetch_add(1, Ordering::Relaxed);
            break;
        };
        if execute.contains(peer, &[digest])? {
            shared
                .batches
                .follower_shape_rejections
                .fetch_add(1, Ordering::Relaxed);
            break;
        }
        let Ok(candidate_handle) = pair::validate(&candidate, shared, &mut state) else {
            shared
                .batches
                .follower_state_rejections
                .fetch_add(1, Ordering::Relaxed);
            break;
        };
        let (offset, xid) = (candidate.offset, candidate.xid);
        input.consume(&mut frame)?;
        credits[held.len()] = frame.credit.take();
        held.push(Held {
            frame,
            _request: request,
            offset,
            xid,
            digest,
            handle: candidate_handle,
        });
    }
    let parsed: Vec<_> = std::iter::once(first_write)
        .chain(held.iter().map(|r| {
            pair::shape::parse(r.frame.body(), &shared.config).expect("validated batch record")
        }))
        .collect();
    let writes: Vec<_> = parsed.iter().map(|r| (r.offset, r.data)).collect();
    let mut handles = [handle; MAX_RECORDS];
    for (entry, record) in handles[1..].iter_mut().zip(&held) {
        *entry = record.handle;
    }
    let handles = &handles[..writes.len()];
    let multiple = handles.iter().any(|other| *other != handle);
    let result = if writes.len() >= 2 {
        // Keep lock/open state stable for all inodes until a cross-inode publication completes.
        let mut pin = (!multiple)
            .then(|| {
                super::state_io::Pin::begin(shared, &mut state, parsed.iter().map(|r| r.stateid))
            })
            .flatten();
        let started = std::time::Instant::now();
        if let Some(pin) = &mut pin {
            drop(state);
            shared.batches.unlocked.fetch_add(1, Ordering::Relaxed);
            let result = backend_write(shared, &writes, handles, &parsed[0].principal);
            let elapsed = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            shared
                .batches
                .backend_total
                .fetch_add(elapsed, Ordering::Relaxed);
            shared
                .batches
                .backend_max
                .fetch_max(elapsed, Ordering::Relaxed);
            let started = std::time::Instant::now();
            state = shared
                .state
                .lock()
                .map_err(|_| io::Error::other("NFS state poisoned"))?;
            let waited = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            shared
                .batches
                .reacquire_total
                .fetch_add(waited, Ordering::Relaxed);
            shared
                .batches
                .reacquire_max
                .fetch_max(waited, Ordering::Relaxed);
            pin.finish(&mut state);
            // A concurrent read/maintenance persistence failure must not reopen a fenced server.
            result.map(|outcome| {
                outcome.and_then(|counts| {
                    state.ensure_serving().map_err(WriteGroupError::Failed)?;
                    Ok(counts)
                })
            })
        } else {
            let result = backend_write(shared, &writes, handles, &parsed[0].principal);
            let elapsed = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            shared
                .batches
                .backend_total
                .fetch_add(elapsed, Ordering::Relaxed);
            shared
                .batches
                .backend_max
                .fetch_max(elapsed, Ordering::Relaxed);
            result
        }
    } else {
        None
    };
    let mut replies = Vec::with_capacity(parsed.len());
    if let Some(result) = result {
        let result = result.and_then(|counts| {
            if counts.len() == writes.len()
                && counts
                    .iter()
                    .zip(&writes)
                    .all(|(count, (_, bytes))| *count == bytes.len())
            {
                Ok(counts)
            } else {
                Err(WriteGroupError::Failed(NfsError(SERVERFAULT)))
            }
        });
        if result.is_ok() {
            shared.batches.committed.fetch_add(1, Ordering::Relaxed);
            if multiple {
                shared.batches.cross_inode.fetch_add(1, Ordering::Relaxed);
            }
            shared
                .batches
                .requests
                .fetch_add(writes.len() as u64, Ordering::Relaxed);
            shared
                .batches
                .maximum
                .fetch_max(writes.len() as u64, Ordering::Relaxed);
        } else {
            shared.batches.failed.fetch_add(1, Ordering::Relaxed);
        }
        // All members were received before this successful common post-commit point.
        let mut post = None;
        for (index, write) in parsed.iter().enumerate() {
            let handle = handles[index];
            if index != 0 && handles[index - 1] != handle {
                post = None;
            }
            let outcome = match &result {
                Ok(counts) => Ok(counts[index]),
                Err(WriteGroupError::Rejected { inode, error }) if *inode == handle.0 => {
                    Err(*error)
                }
                Err(WriteGroupError::Rejected { .. }) => Err(NfsError(DELAY)),
                Err(WriteGroupError::Failed(error)) => Err(*error),
            };
            replies.push(pair::reply::encode_cached(
                write, handle, outcome, shared, &mut state, &mut post,
            ));
        }
    } else {
        shared.batches.fallback.fetch_add(1, Ordering::Relaxed);
        replies.push(original(first, shared, &mut state));
        for record in &held {
            replies.push(original(record.frame.body(), shared, &mut state));
        }
    }
    execute.remember(
        peer,
        std::iter::once(first_digest)
            .chain(held.iter().map(|r| r.digest))
            .zip(replies.iter().map(Vec::as_slice)),
    )?;
    drop(parsed);
    drop(writes);
    drop(held);
    Ok(replies)
}

fn backend_write(
    shared: &Shared,
    writes: &[(u64, &[u8])],
    handles: &[super::operations::Handle],
    principal: &crate::rpc::Principal,
) -> Option<WriteGroupResult> {
    let first = handles[0];
    let check = |attrs: &crate::Attributes| {
        if !handles.contains(&(attrs.inode, attrs.generation))
            || handles
                .iter()
                .any(|&(inode, generation)| inode == attrs.inode && generation != attrs.generation)
        {
            return Err(NfsError(STALE));
        }
        super::operations::writable(&shared.config)?;
        super::operations::regular(attrs)?;
        super::operations::access(attrs, principal, 2)
    };
    if handles.iter().all(|handle| *handle == first) {
        if let Some(result) = shared
            .fs
            .write_journal_group_checked(first.0, writes, &check)
        {
            return Some(result.map_err(WriteGroupError::Failed));
        }
        let result = match shared.fs.prepare_write_batch(first.0, writes) {
            Some(prepared) => prepared.and_then(|prepared| prepared.publish(&check)),
            None => shared.fs.write_batch(first.0, writes)?,
        };
        return Some(result.map_err(WriteGroupError::Failed));
    }
    let mut group = [(0, 0, &[][..]); MAX_RECORDS];
    let entries = &mut group[..writes.len()];
    for ((entry, &(offset, bytes)), &(inode, _)) in entries.iter_mut().zip(writes).zip(handles) {
        *entry = (inode, offset, bytes);
    }
    if let Some(result) = shared
        .fs
        .write_journal_group_across_inodes_checked(entries, &check)
    {
        return Some(result);
    }
    // Independent dispatch can report the exact failing member if read-only preparation failed.
    let prepared = shared.fs.prepare_write_group(entries)?.ok()?;
    Some(prepared.publish_group(&check))
}

#[cfg(test)]
mod tests;
