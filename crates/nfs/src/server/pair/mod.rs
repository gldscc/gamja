//! Opportunistic two-WRITE publication. No timer, additional worker or unbounded queue.
pub(super) mod receive;
pub(super) mod reply;
pub(super) mod shape;
use super::{Shared, operations};
use crate::{state::State, wire::*};
use bytes::Bytes;
use std::{io, net::IpAddr};

#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PairStats {
    pub received_pairs: u64,
    pub eligible_pairs: u64,
    pub committed_pairs: u64,
    pub unsupported_pairs: u64,
    pub failed_pairs: u64,
}
#[cfg(test)]
#[derive(Default)]
pub(super) struct Counters {
    received: AtomicU64,
    eligible: AtomicU64,
    committed: AtomicU64,
    unsupported: AtomicU64,
    failed: AtomicU64,
}
#[cfg(not(test))]
#[derive(Default)]
pub(super) struct Counters;

#[cfg(test)]
impl Counters {
    pub(super) fn new() -> Self {
        Self::default()
    }
    pub(super) fn received(&self) {
        self.received.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn eligible(&self) {
        self.eligible.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn unsupported(&self) {
        self.unsupported.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn committed(&self) {
        self.committed.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn failed(&self) {
        self.failed.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn snapshot(&self) -> PairStats {
        PairStats {
            received_pairs: self.received.load(Ordering::Relaxed),
            eligible_pairs: self.eligible.load(Ordering::Relaxed),
            committed_pairs: self.committed.load(Ordering::Relaxed),
            unsupported_pairs: self.unsupported.load(Ordering::Relaxed),
            failed_pairs: self.failed.load(Ordering::Relaxed),
        }
    }
}

#[cfg(not(test))]
impl Counters {
    #[inline]
    pub(super) const fn new() -> Self {
        Self
    }
    #[inline]
    pub(super) fn received(&self) {}
    #[inline]
    pub(super) fn eligible(&self) {}
    #[inline]
    pub(super) fn unsupported(&self) {}
    #[inline]
    pub(super) fn committed(&self) {}
    #[inline]
    pub(super) fn failed(&self) {}
}
pub(super) fn validate(
    write: &shape::Write<'_>,
    shared: &Shared,
    state: &mut State,
) -> Result<operations::Handle> {
    let handle = operations::decode_handle(write.handle, state, shared.fs.export_id())?;
    let attrs = operations::attrs(Some(handle), shared.fs.as_ref())?;
    operations::writable(&shared.config)?;
    operations::regular(&attrs)?;
    operations::check_io(state, &attrs, write.stateid, &write.principal, true)?;
    operations::access(&attrs, &write.principal, 2)?;
    Ok(handle)
}
pub(super) enum Attempt {
    Pair([Bytes; 2]),
    First(Bytes),
}
pub(super) fn dispatch(
    first: &[u8],
    second: &[u8],
    first_digest: [u8; 32],
    peer: IpAddr,
    shared: &Shared,
) -> io::Result<Option<Attempt>> {
    let Some(first_write) = shape::parse(first, &shared.config) else {
        return Ok(None);
    };
    let Some(second_write) = shape::parse(second, &shared.config) else {
        return Ok(None);
    };
    let a = &first_write;
    let b = &second_write;
    if a.xid == b.xid
        || a.handle != b.handle
        || a.principal.uid != b.principal.uid
        || a.principal.gid != b.principal.gid
        || a.principal.groups != b.principal.groups
        || !(a.offset + a.data.len() as u64 <= b.offset
            || b.offset + b.data.len() as u64 <= a.offset)
    {
        return Ok(None);
    }
    let digests = [first_digest, *blake3::hash(second).as_bytes()];
    let execute = shared.replays.exclusive()?;
    if execute.contains(peer, &digests)? {
        return Ok(None);
    }
    let mut state = shared.state.lock();
    let pending_expiry = match state
        .ensure_serving()
        .and_then(|_| state.reap_expired_in_memory(shared.fs.as_ref()))
    {
        Ok(pending) => pending,
        Err(error) => {
            drop(state);
            let response = Bytes::from(crate::rpc::accepted(
                a.xid,
                0,
                &super::compound::response(error.0, a.tag, 0, &[]),
            ));
            execute.remember(peer, [(digests[0], response.clone())])?;
            return Ok(Some(Attempt::First(response)));
        }
    };
    let Ok(handle) = validate(a, shared, &mut state) else {
        drop(state);
        shared.enqueue_expiry_persist(pending_expiry);
        return Ok(None);
    };
    if validate(b, shared, &mut state) != Ok(handle) {
        drop(state);
        shared.enqueue_expiry_persist(pending_expiry);
        return Ok(None);
    }
    shared.pairs.eligible();
    let Some(result) = shared
        .fs
        .write_pair(handle.0, a.offset, a.data, b.offset, b.data)
    else {
        drop(state);
        shared.enqueue_expiry_persist(pending_expiry);
        shared.pairs.unsupported();
        return Ok(None);
    };
    let result = result.and_then(|counts| {
        if counts == [a.data.len(), b.data.len()] {
            Ok(counts)
        } else {
            Err(NfsError(SERVERFAULT))
        }
    });
    if result.is_ok() {
        shared.pairs.committed();
    } else {
        shared.pairs.failed();
    }
    let responses = [
        Bytes::from(reply::encode(
            a,
            handle,
            result.map(|n| n[0]),
            shared,
            &mut state,
        )),
        Bytes::from(reply::encode(
            b,
            handle,
            result.map(|n| n[1]),
            shared,
            &mut state,
        )),
    ];
    drop(state);
    shared.enqueue_expiry_persist(pending_expiry);
    execute.remember(peer, digests.into_iter().zip(responses.iter().cloned()))?;
    Ok(Some(Attempt::Pair(responses)))
}

#[cfg(test)]
pub(crate) mod tests;
