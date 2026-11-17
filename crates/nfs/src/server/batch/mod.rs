//! Native-only opportunistic groups: up to four 64 KiB writes (one 256 KiB codec quantum).
//! This increases the service quantum, not the configured connection, I/O or Store limits.
mod receive;
use super::{Request, Shared, compound, pair, remember};
use crate::{rpc, wire::*};
use std::{
    io,
    net::{IpAddr, TcpStream},
    sync::atomic::{AtomicU64, Ordering},
};

const MAX_RECORDS: usize = 4;
const WRITE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchStats {
    pub groups_committed: u64,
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
}
#[derive(Default)]
pub(super) struct Counters {
    committed: AtomicU64,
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
}
impl Counters {
    pub(super) fn snapshot(&self) -> BatchStats {
        BatchStats {
            groups_committed: self.committed.load(Ordering::Relaxed),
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
        }
    }
}
pub(super) struct Completed {
    result: io::Result<Vec<Vec<u8>>>,
    first_lease: Box<dyn Send>,
}
impl Completed {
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
}

pub(super) fn dispatch(
    stream: &mut TcpStream,
    first: &[u8],
    capacity: usize,
    peer: IpAddr,
    shared: &Shared,
) -> io::Result<Option<Completed>> {
    coordinate(&mut receive::Socket(stream), first, capacity, peer, shared)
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
    capacity: usize,
    peer: IpAddr,
    shared: &Shared,
) -> io::Result<Option<Completed>> {
    if shared.config.max_io_bytes as usize != WRITE_BYTES {
        return Ok(None);
    }
    let Some(first_write) = pair::shape::parse(first, &shared.config) else {
        return Ok(None);
    };
    let inode = u64::from_be_bytes(first_write.handle[..8].try_into().unwrap());
    let Some(Ok(limit)) = shared.fs.write_batch_limit(inode) else {
        return Ok(None);
    };
    if limit <= 2 {
        return Ok(None);
    }
    let limit = limit.min(MAX_RECORDS);
    let Some(Ok(first_lease)) = capacity
        .checked_add(receive::RECORD_OVERHEAD)
        .and_then(|bytes| shared.fs.reserve_write_buffer(inode, bytes))
    else {
        shared.batches.refused.fetch_add(1, Ordering::Relaxed);
        shared.batches.fallback.fetch_add(1, Ordering::Relaxed);
        return Ok(None);
    };
    let result = prepare(input, first, first_write, limit, peer, shared);
    Ok(Some(Completed {
        result,
        first_lease,
    }))
}
fn prepare(
    input: &mut impl receive::Input,
    first: &[u8],
    first_write: pair::shape::Write<'_>,
    limit: usize,
    peer: IpAddr,
    shared: &Shared,
) -> io::Result<Vec<Vec<u8>>> {
    let inode = u64::from_be_bytes(first_write.handle[..8].try_into().unwrap());
    let first_digest = *blake3::hash(first).as_bytes();
    let mut replays = shared
        .replays
        .lock()
        .map_err(|_| io::Error::other("NFS replay cache poisoned"))?;
    if let Some(cached) = replays
        .iter()
        .find(|r| r.peer == peer && r.digest == first_digest)
    {
        return Ok(vec![cached.response.clone()]);
    }
    let mut state = shared
        .state
        .lock()
        .map_err(|_| io::Error::other("NFS state poisoned"))?;
    if let Err(error) = state
        .ensure_serving()
        .and_then(|_| state.expire_if_due(shared.fs.as_ref()))
    {
        let reply = rpc::accepted(
            first_write.xid,
            0,
            &compound::response(error.0, first_write.tag, 0, &[]),
        );
        remember(&mut replays, shared, peer, first_digest, &reply);
        return Ok(vec![reply]);
    }
    let handle = match pair::validate(&first_write, shared, &mut state) {
        Ok(handle) => handle,
        Err(_) => {
            let reply = original(first, shared, &mut state);
            remember(&mut replays, shared, peer, first_digest, &reply);
            shared.batches.fallback.fetch_add(1, Ordering::Relaxed);
            return Ok(vec![reply]);
        }
    };
    let mut held = Vec::<Held<'_>>::with_capacity(limit - 1);
    while held.len() + 1 < limit {
        let mut frame = match input.preview(inode, shared)? {
            receive::Available::Missing => break,
            receive::Available::Refused => {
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
                let same = candidate.handle == first_write.handle
                    && candidate.principal.uid == first_write.principal.uid
                    && candidate.principal.gid == first_write.principal.gid
                    && candidate.principal.groups == first_write.principal.groups;
                let separate = |offset: u64| {
                    candidate.offset + WRITE_BYTES as u64 <= offset
                        || offset + WRITE_BYTES as u64 <= candidate.offset
                };
                if !same
                    || candidate.xid == first_write.xid
                    || !separate(first_write.offset)
                    || held
                        .iter()
                        .any(|r| r.xid == candidate.xid || !separate(r.offset))
                {
                    return None;
                }
                let digest = *blake3::hash(frame.body()).as_bytes();
                if replays.iter().any(|r| r.peer == peer && r.digest == digest) {
                    return None;
                }
                if pair::validate(&candidate, shared, &mut state).ok()? != handle {
                    return None;
                }
                Some((candidate.offset, candidate.xid, digest))
            })
        };
        let Some((offset, xid, digest)) = accepted else {
            break;
        };
        input.consume(&mut frame)?;
        held.push(Held {
            frame,
            _request: request,
            offset,
            xid,
            digest,
        });
    }
    let parsed: Vec<_> = std::iter::once(first_write)
        .chain(held.iter().map(|r| {
            pair::shape::parse(r.frame.body(), &shared.config).expect("validated batch record")
        }))
        .collect();
    let writes: Vec<_> = parsed.iter().map(|r| (r.offset, r.data)).collect();
    let result = if writes.len() >= 2 {
        let mut pin =
            super::state_io::Pin::begin(shared, &mut state, parsed.iter().map(|r| r.stateid));
        let started = std::time::Instant::now();
        if let Some(pin) = &mut pin {
            drop(state);
            shared.batches.unlocked.fetch_add(1, Ordering::Relaxed);
            let result = backend_write(shared, inode, &writes, handle, &parsed[0].principal);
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
                    state.ensure_serving()?;
                    Ok(counts)
                })
            })
        } else {
            let result = backend_write(shared, inode, &writes, handle, &parsed[0].principal);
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
                Err(NfsError(SERVERFAULT))
            }
        });
        if result.is_ok() {
            shared.batches.committed.fetch_add(1, Ordering::Relaxed);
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
            replies.push(pair::reply::encode_cached(
                write,
                handle,
                result.as_ref().map(|counts| counts[index]).map_err(|e| *e),
                shared,
                &mut state,
                &mut post,
            ));
        }
    } else {
        shared.batches.fallback.fetch_add(1, Ordering::Relaxed);
        replies.push(original(first, shared, &mut state));
        for record in &held {
            replies.push(original(record.frame.body(), shared, &mut state));
        }
    }
    for (digest, reply) in std::iter::once(first_digest)
        .chain(held.iter().map(|r| r.digest))
        .zip(&replies)
    {
        remember(&mut replays, shared, peer, digest, reply);
    }
    drop(parsed);
    drop(writes);
    drop(held);
    Ok(replies)
}

fn backend_write(
    shared: &Shared,
    inode: u64,
    writes: &[(u64, &[u8])],
    handle: super::operations::Handle,
    principal: &crate::rpc::Principal,
) -> Option<Result<Vec<usize>>> {
    match shared.fs.prepare_write_batch(inode, writes) {
        Some(prepared) => Some(prepared.and_then(|prepared| {
            prepared.publish(&|attrs| {
                if attrs.inode != handle.0 || attrs.generation != handle.1 {
                    return Err(NfsError(STALE));
                }
                super::operations::writable(&shared.config)?;
                super::operations::regular(attrs)?;
                super::operations::access(attrs, principal, 2)
            })
        })),
        None => shared.fs.write_batch(inode, writes),
    }
}

#[cfg(test)]
mod tests;
