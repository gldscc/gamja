//! Native-only opportunistic groups: up to four 64 KiB writes (one 256 KiB codec quantum).
//! This increases the service quantum, not the configured connection, I/O or Store limits.
mod commit;
mod prepare;
mod receive;

#[cfg(test)]
use prepare::coordinate;

use super::{Request, Shared, compound, operations::Handle};
use crate::rpc;
use bytes::Bytes;
use model::AtomicPeak;
use std::{
    io,
    net::{IpAddr, TcpStream},
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) const MAX_RECORDS: usize = 4;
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
}
#[derive(Default)]
pub(super) struct Counters {
    committed: AtomicU64,
    cross_inode: AtomicU64,
    requests: AtomicU64,
    maximum: AtomicPeak,
    failed: AtomicU64,
    refused: AtomicU64,
    fallback: AtomicU64,
    unlocked: AtomicU64,
    backend_total: AtomicU64,
    backend_max: AtomicPeak,
    reacquire_total: AtomicU64,
    reacquire_max: AtomicPeak,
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
}
impl Counters {
    pub(super) fn snapshot(&self) -> BatchStats {
        BatchStats {
            groups_committed: self.committed.load(Ordering::Relaxed),
            cross_inode_groups_committed: self.cross_inode.load(Ordering::Relaxed),
            write_requests_committed: self.requests.load(Ordering::Relaxed),
            max_records: self.maximum.load(),
            groups_failed: self.failed.load(Ordering::Relaxed),
            buffer_refusals: self.refused.load(Ordering::Relaxed),
            fallbacks: self.fallback.load(Ordering::Relaxed),
            state_unlocked_groups: self.unlocked.load(Ordering::Relaxed),
            backend_ns_total: self.backend_total.load(Ordering::Relaxed),
            backend_ns_max: self.backend_max.load(),
            state_reacquire_ns_total: self.reacquire_total.load(Ordering::Relaxed),
            state_reacquire_ns_max: self.reacquire_max.load(),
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
        }
    }
}
pub(super) struct Completed {
    result: io::Result<Vec<Bytes>>,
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

    pub(super) fn finish(self, first: Vec<u8>, request: Request<'_>) -> io::Result<Vec<Bytes>> {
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
    handle: Handle,
}

pub(super) fn dispatch(
    stream: &mut TcpStream,
    first: &[u8],
    first_digest: [u8; 32],
    capacity: usize,
    peer: IpAddr,
    shared: &Shared,
) -> io::Result<Option<Completed>> {
    prepare::coordinate(
        &mut receive::Socket(stream),
        first,
        first_digest,
        capacity,
        peer,
        shared,
    )
}

pub(super) fn handle_inode(handle: &[u8]) -> Option<u64> {
    handle
        .get(..8)
        .and_then(|bytes| model::binary::read_u64_be(bytes).ok())
}

pub(super) fn original(bytes: &[u8], shared: &Shared, state: &mut crate::state::State) -> Vec<u8> {
    let Ok(call) = rpc::decode(bytes, shared.config.root_squash) else {
        let xid = bytes
            .get(..4)
            .and_then(|bytes| model::binary::read_u32_be(bytes).ok())
            .unwrap_or(0);
        return rpc::accepted(xid, 4, &[]);
    };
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

pub(super) fn lock_state(
    shared: &Shared,
) -> io::Result<std::sync::MutexGuard<'_, crate::state::State>> {
    shared
        .state
        .lock()
        .map_err(|_| io::Error::other("NFS state poisoned"))
}

#[cfg(test)]
mod peak_tests {
    use super::Counters;
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[test]
    fn counters_atomic_peak_monotonic_and_concurrent_snapshot() {
        let counters = Arc::new(Counters::default());
        let initial = counters.snapshot();
        assert_eq!(initial.max_records, 0);
        assert_eq!(initial.backend_ns_max, 0);
        assert_eq!(initial.state_reacquire_ns_max, 0);

        let threads = 8usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let counters = Arc::clone(&counters);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                let mut prev_reacquire = 0u64;
                let mut prev_backend = 0u64;
                let mut prev_records = 0u64;
                for step in 1..=200u64 {
                    let v =
                        ((tid as u64 + 1) * 1000) + if step % 2 == 0 { step } else { 201 - step };
                    let r = counters.reacquire_max.observe(v);
                    let b = counters.backend_max.observe(v * 2);
                    let expected_min_records = (tid as u64 % 4) + 1;
                    let m = counters.maximum.observe(expected_min_records);
                    assert!(r >= v && r >= prev_reacquire);
                    assert!(b >= v * 2 && b >= prev_backend);
                    assert!(m >= expected_min_records && m >= prev_records);
                    prev_reacquire = r;
                    prev_backend = b;
                    prev_records = m;
                }
            }));
        }
        for h in handles {
            h.join().expect("peak worker panicked");
        }

        let snap = counters.snapshot();
        let expected_reacquire = (threads as u64) * 1000 + 200;
        assert_eq!(snap.state_reacquire_ns_max, expected_reacquire);
        assert_eq!(snap.backend_ns_max, expected_reacquire * 2);
        assert_eq!(snap.max_records, 4);

        // Observing smaller values must never regress existing peaks.
        assert_eq!(counters.reacquire_max.observe(1), expected_reacquire);
        assert_eq!(counters.backend_max.observe(0), expected_reacquire * 2);
        assert_eq!(counters.maximum.observe(1), 4);
        let snap_after = counters.snapshot();
        assert_eq!(snap_after.state_reacquire_ns_max, expected_reacquire);
        assert_eq!(snap_after.backend_ns_max, expected_reacquire * 2);
        assert_eq!(snap_after.max_records, 4);
    }
}

#[cfg(test)]
mod tests;
