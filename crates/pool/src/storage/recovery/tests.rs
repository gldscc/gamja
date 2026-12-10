#![allow(clippy::disallowed_types)]
use super::super::tests::{req, setup};
use super::{Finalization, PublicationRetry, PublicationRetryProgress};
use contracts::MAX_DECISION_BATCH;
use model::{ExponentialBackoff, OperationDecision, OperationId};
use std::time::{Duration, Instant};

const BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(100, 400);
const MS: Duration = Duration::from_millis(1);

#[test]
fn idle_tick_never_scans_outbox() {
    let (st, s) = setup();
    let retry = PublicationRetry::new(BACKOFF);
    assert!(retry.tick(&[&st], Instant::now()).is_none());
    assert!(s.lock().unwrap().events.is_empty());
    assert_eq!(retry.progress(), PublicationRetryProgress::default());
}

#[test]
fn apply_and_acknowledgement_faults_clear_live_without_restart_or_replay() {
    for ack_fault in [false, true] {
        let (st, s) = setup();
        let fail = |n: usize| {
            let mut g = s.lock().unwrap();
            if ack_fault {
                g.acknowledgement_failures = n;
            } else {
                g.notification_failures = n;
            }
        };
        fail(1);
        let outcome = st.upload(&req(1), &mut &b"payload"[..]).unwrap();
        assert!(matches!(outcome.finalization, Finalization::Deferred(_)));
        assert!(s.lock().unwrap().queued.is_some());

        // The fault persists through the first live attempt: the entry stays queued.
        fail(1);
        let retry = PublicationRetry::new(BACKOFF);
        let t0 = Instant::now();
        let first = retry.tick(&[&st], t0).expect("armed role must be drained");
        assert!(first.error.is_some() && first.pending && first.applied == 0);
        assert!(s.lock().unwrap().queued.is_some());
        let progress = retry.progress();
        assert_eq!((progress.attempts, progress.failures), (1, 1));
        assert_eq!(progress.retry_at, Some(t0 + 100 * MS));
        assert!(progress.pending);

        // Backoff gates retries without touching metadata.
        let events = s.lock().unwrap().events.len();
        assert!(retry.tick(&[&st], t0 + 99 * MS).is_none());
        assert_eq!(s.lock().unwrap().events.len(), events);

        // The fault cleared: the next live attempt applies and acknowledges the decision.
        let second = retry.tick(&[&st], t0 + 100 * MS).expect("backoff elapsed");
        assert!(second.error.is_none() && !second.pending);
        assert_eq!(second.applied, 1);
        {
            let g = s.lock().unwrap();
            assert!(g.queued.is_none());
            assert!(matches!(g.decision, Some(OperationDecision::Committed(_))));
            // No request replay: exactly one upload began.
            assert_eq!(g.events.iter().filter(|e| **e == "begin").count(), 1);
        }
        let progress = retry.progress();
        assert_eq!(
            (progress.attempts, progress.applied, progress.failures),
            (2, 1, 1)
        );
        assert!(!progress.pending && progress.retry_at.is_none());

        // Disarmed after success: later ticks are idle and never rescan.
        let events = s.lock().unwrap().events.len();
        assert!(retry.tick(&[&st], t0 + Duration::from_secs(5)).is_none());
        assert_eq!(s.lock().unwrap().events.len(), events);
    }
}

#[test]
fn repeated_failures_back_off_exponentially_up_to_the_cap() {
    let (st, s) = setup();
    s.lock().unwrap().notification_failures = 6;
    assert!(matches!(
        st.upload(&req(1), &mut &b"payload"[..])
            .unwrap()
            .finalization,
        Finalization::Deferred(_)
    ));
    let retry = PublicationRetry::new(BACKOFF);
    let mut now = Instant::now();
    for expected in [100, 200, 400, 400, 400] {
        let attempt = retry.tick(&[&st], now).expect("retry is due");
        assert!(attempt.error.is_some());
        let retry_at = retry
            .progress()
            .retry_at
            .expect("failure schedules a retry");
        assert_eq!(retry_at, now + expected * MS);
        now = retry_at;
    }
    let attempt = retry.tick(&[&st], now).expect("retry is due");
    assert!(attempt.error.is_none() && attempt.applied == 1);
    assert!(s.lock().unwrap().queued.is_none());
    // Success resets the schedule: the next failure starts from the base delay again.
    s.lock().unwrap().outbox_override = Some(vec![OperationDecision::Aborted(req(9))]);
    s.lock().unwrap().notification_failures = 1;
    st.arm_deferred();
    assert!(retry.tick(&[&st], now).unwrap().error.is_some());
    assert_eq!(retry.progress().retry_at, Some(now + 100 * MS));
}

#[test]
fn each_tick_drains_one_bounded_batch_and_rearms_remaining_work() {
    let (st, s) = setup();
    let (idle, idle_fixture) = setup();
    let total = MAX_DECISION_BATCH + 1;
    s.lock().unwrap().outbox_override = Some(
        (1..=total as u128)
            .map(|op| OperationDecision::Aborted(req(op)))
            .collect(),
    );
    st.arm_deferred();
    let retry = PublicationRetry::new(BACKOFF);
    let now = Instant::now();
    let first = retry.tick(&[&st, &idle], now).expect("armed role");
    assert!(first.error.is_none() && first.pending);
    assert_eq!(first.applied, MAX_DECISION_BATCH);
    assert!(retry.progress().pending && retry.progress().retry_at.is_none());
    let second = retry.tick(&[&st, &idle], now).expect("re-armed role");
    assert!(second.error.is_none() && !second.pending);
    assert_eq!(second.applied, 1);
    assert!(
        s.lock()
            .unwrap()
            .outbox_override
            .as_ref()
            .unwrap()
            .is_empty()
    );
    assert!(retry.tick(&[&st, &idle], now).is_none());
    // An unarmed role is never scanned.
    assert!(idle_fixture.lock().unwrap().events.is_empty());
    assert_eq!(retry.progress().applied, total as u64);
}

#[test]
fn mixed_success_and_failure_batch_preserves_partial_progress_and_open_stays_fail_closed() {
    let (st, s) = setup();
    s.lock().unwrap().outbox_override = Some(vec![
        OperationDecision::Aborted(req(1)),
        OperationDecision::Aborted(req(2)),
        OperationDecision::Aborted(req(3)),
    ]);
    // Entry 1 succeeds and is durably acknowledged; entry 2 fails delivery.
    s.lock().unwrap().fail_notification_op = Some(OperationId(2));
    st.arm_deferred();

    let retry = PublicationRetry::new(BACKOFF);
    let t0 = Instant::now();
    let first = retry.tick(&[&st], t0).expect("armed role must be drained");
    assert_eq!(first.applied, 1);
    assert!(first.pending && first.error.is_some());
    let progress = retry.progress();
    assert_eq!(
        (progress.attempts, progress.applied, progress.failures),
        (1, 1, 1)
    );
    assert!(progress.pending);
    assert_eq!(progress.retry_at, Some(t0 + 100 * MS));
    assert_eq!(s.lock().unwrap().outbox_override.as_ref().unwrap().len(), 2);

    // Next attempt after backoff clears entries 2 and 3; cumulative applied equals all 3.
    let second = retry.tick(&[&st], t0 + 100 * MS).expect("backoff elapsed");
    assert_eq!(second.applied, 2);
    assert!(!second.pending && second.error.is_none());
    assert!(
        s.lock()
            .unwrap()
            .outbox_override
            .as_ref()
            .unwrap()
            .is_empty()
    );
    let progress = retry.progress();
    assert_eq!(
        (progress.attempts, progress.applied, progress.failures),
        (2, 3, 1)
    );
    assert!(!progress.pending && progress.retry_at.is_none());

    // Open-time reconcile_outbox remains fail-closed on a mixed success/failure batch.
    {
        let mut g = s.lock().unwrap();
        g.outbox_override = Some(vec![
            OperationDecision::Aborted(req(10)),
            OperationDecision::Aborted(req(11)),
        ]);
        g.fail_notification_op = Some(OperationId(11));
    }
    assert!(st.reconcile_outbox(MAX_DECISION_BATCH).is_err());
    assert_eq!(s.lock().unwrap().outbox_override.as_ref().unwrap().len(), 1);
}
