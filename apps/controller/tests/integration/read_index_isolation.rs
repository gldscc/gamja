use super::common::*;
use contracts::controller::{JoinTokenSpec, PeerRole};
use model::Error;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

struct StopReadersOnDrop<'a>(&'a AtomicBool);

impl Drop for StopReadersOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[test]
fn reader_stop_guard_signals_before_unwind_joins_readers() {
    let stop = AtomicBool::new(false);
    let reader_observed_stop = AtomicBool::new(false);
    let failure = std::panic::catch_unwind(|| {
        thread::scope(|scope| {
            let _stop_readers = StopReadersOnDrop(&stop);
            let _reader = scope.spawn(|| {
                // Bound the regression itself even if the stop guard is broken.
                let deadline = Instant::now() + Duration::from_secs(5);
                while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(1));
                }
                reader_observed_stop.store(stop.load(Ordering::Relaxed), Ordering::Relaxed);
            });
            panic!("injected write failure");
        });
    });
    assert!(failure.is_err());
    assert!(reader_observed_stop.load(Ordering::Relaxed));
}

#[test]
fn concurrent_linearizable_reads_through_real_transport_preserve_raft_progress() {
    let tmp = tempfile::tempdir().unwrap();
    let (cfgs, listeners, init) = build_three_node_cluster(tmp.path(), "read-index-iso").unwrap();
    let (nodes, ldr, seeds, _) = start_three_nodes(&cfgs, listeners).unwrap();
    let follower_idx = (ldr + 1) % 3;
    let initial_term = nodes[ldr]
        .as_ref()
        .unwrap()
        .store()
        .raft_meta()
        .current_term;
    let initial_follower_applied = nodes[follower_idx]
        .as_ref()
        .unwrap()
        .store()
        .raft_meta()
        .applied_order;

    let leader_client = mk_admin(vec![seeds[ldr].clone()], &init).unwrap();
    let follower_client = mk_admin(vec![seeds[follower_idx].clone()], &init).unwrap();

    // Drive 24 concurrent linearizable readers (> blocking worker pool & > read admission cap)
    // through the real mTLS transport servers on both the follower and the leader.
    let stop = Arc::new(AtomicBool::new(false));
    let ok_reads = Arc::new(AtomicUsize::new(0));
    let rejected_reads = Arc::new(AtomicUsize::new(0));

    thread::scope(|scope| {
        // Drop within the scope closure, before thread::scope implicitly joins
        // readers on unwind (e.g. when a leader write fails).
        let stop_readers = StopReadersOnDrop(&stop);
        let mut readers = Vec::new();
        for i in 0..24 {
            let client = if i % 2 == 0 {
                follower_client.clone()
            } else {
                leader_client.clone()
            };
            let stop = Arc::clone(&stop);
            let ok_reads = Arc::clone(&ok_reads);
            let rejected_reads = Arc::clone(&rejected_reads);
            readers.push(scope.spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let res = if i % 2 == 0 {
                        client.cluster_snapshot().map(|_| ())
                    } else {
                        client.list_events().map(|_| ())
                    };
                    match res {
                        Ok(()) => {
                            ok_reads.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(Error::ResourceExhausted(_)) => {
                            rejected_reads.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(other) => {
                            panic!("unexpected linearizable read error under load: {other:?}");
                        }
                    }
                }
            }));
        }

        // Concurrently commit 8 Raft writes on the leader while the 24 readers pound both nodes.
        for n in 0..8 {
            leader_client
                .issue_join_token(&JoinTokenSpec {
                    role: PeerRole::Agent,
                    node_hint: Some(format!("iso-agent-{n}")),
                    ttl_secs: 3600,
                    max_uses: 1,
                })
                .expect("leader write must continue making progress under concurrent reads");
        }

        // Verify heartbeats + log application keep advancing on the follower while reads are active.
        let leader_applied = nodes[ldr]
            .as_ref()
            .unwrap()
            .store()
            .raft_meta()
            .applied_order;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let applied = nodes[follower_idx]
                .as_ref()
                .unwrap()
                .store()
                .raft_meta()
                .applied_order;
            if applied >= leader_applied {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }

        drop(stop_readers);
        for reader in readers {
            reader.join().unwrap();
        }
    });

    assert!(
        ok_reads.load(Ordering::Relaxed) > 0,
        "expected linearizable reads to succeed during concurrent load"
    );
    let leader_node = nodes[ldr].as_ref().unwrap();
    let follower_node = nodes[follower_idx].as_ref().unwrap();
    assert!(
        leader_node.is_leader(),
        "leader lost leadership under read load"
    );
    assert_eq!(
        leader_node.store().raft_meta().current_term,
        initial_term,
        "term advanced unexpectedly due to heartbeat starvation"
    );
    assert!(follower_node.has_active_quorum());
    assert!(
        follower_node.store().raft_meta().applied_order
            >= leader_node.store().raft_meta().applied_order
            && follower_node.store().raft_meta().applied_order > initial_follower_applied,
        "follower failed to apply replicated writes during concurrent linearizable reads"
    );

    // Post-burst linearizable read on the follower succeeds and observes the latest revision.
    let snap = follower_client.cluster_snapshot().unwrap();
    assert!(
        snap.revision >= leader_node.store().raft_meta().revision,
        "expected follower snapshot revision {} >= leader revision {}",
        snap.revision,
        leader_node.store().raft_meta().revision
    );

    for node in nodes.into_iter().flatten() {
        node.shutdown().unwrap();
    }
}
