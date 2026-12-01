use super::*;
use std::{sync::Barrier, thread};

#[test]
fn concurrent_policy_updates_and_waitfree_exempt_reads_stay_consistent() {
    let initial = ShieldPolicy {
        exempt_principals: vec!["svc:initial".into()],
        ..Default::default()
    };
    let detector = Arc::new(ShieldDetector::new(initial).unwrap());
    let barrier = Barrier::new(5);

    thread::scope(|scope| {
        let writer_det = Arc::clone(&detector);
        let b = &barrier;
        scope.spawn(move || {
            b.wait();
            for step in 0..64u64 {
                let next = ShieldPolicy {
                    enabled: step % 2 == 0,
                    window_secs: 30 + (step % 10),
                    exempt_principals: if step % 3 == 0 {
                        vec!["svc:alpha".into()]
                    } else {
                        vec!["svc:beta".into()]
                    },
                    ..Default::default()
                };
                writer_det.update_policy(next).unwrap();
            }
        });

        for _ in 0..4 {
            let reader_det = Arc::clone(&detector);
            let b = &barrier;
            scope.spawn(move || {
                b.wait();
                for _ in 0..256 {
                    let snap = reader_det.policy();
                    assert!(snap.window_secs >= 30 && snap.window_secs < 40);
                    let _ = reader_det.is_exempt("svc:alpha", "bkt");
                    let _ = reader_det.is_exempt("svc:beta", "bkt");
                    assert!(!reader_det.is_exempt("user:never", "bkt"));
                }
            });
        }
    });
}

#[test]
fn slot_write_event_lookup_mode_and_counter_updates() {
    let create_ext = SlotWriteEvent {
        raw_bytes: 4096,
        clamped_compressed_bytes: 4000,
        mutation: WriteMutation::Create,
        extension: ExtensionMutation::RansomwareSuffix,
        ransom_note: RansomNoteMatch::None,
    };
    assert_eq!(
        create_ext.lookup_mode(),
        SlotLookupMode::RequirePriorDestructiveActivity
    );

    let overwrite = SlotWriteEvent {
        raw_bytes: 2048,
        clamped_compressed_bytes: 2048,
        mutation: WriteMutation::OverwriteOrDelete,
        extension: ExtensionMutation::None,
        ransom_note: RansomNoteMatch::None,
    };
    assert_eq!(overwrite.lookup_mode(), SlotLookupMode::LocateOrClaim);

    let ransom_note = SlotWriteEvent {
        raw_bytes: 512,
        clamped_compressed_bytes: 256,
        mutation: WriteMutation::Create,
        extension: ExtensionMutation::RansomwareSuffix,
        ransom_note: RansomNoteMatch::Detected,
    };
    assert_eq!(ransom_note.lookup_mode(), SlotLookupMode::LocateOrClaim);

    let slot = AtomicSlot::new();
    let t1 = record_slot_write(&slot, overwrite);
    assert_eq!(
        t1,
        SlotWriteTotals {
            ops: 1,
            total_raw_bytes: 2048,
            total_compressed_bytes: 2048,
        }
    );
    assert_eq!(
        read_slot_signals(&slot).alert_severity(),
        AlertSeverity::Suspected
    );

    let t2 = record_slot_write(&slot, create_ext);
    assert_eq!(
        t2,
        SlotWriteTotals {
            ops: 2,
            total_raw_bytes: 6144,
            total_compressed_bytes: 6048,
        }
    );
    let signals = read_slot_signals(&slot);
    assert_eq!(signals.overwrite_ops, 1);
    assert_eq!(signals.extension_mutated_ops, 1);
    assert!(!signals.ransom_note_detected);
    assert_eq!(signals.alert_severity(), AlertSeverity::Definite);

    let _ = record_slot_write(&slot, ransom_note);
    let final_signals = read_slot_signals(&slot);
    assert!(final_signals.ransom_note_detected);
    assert_eq!(final_signals.extension_mutated_ops, 2);
}

#[test]
fn alert_claim_allows_in_window_escalation_from_suspected_to_definite() {
    let slot = AtomicSlot::new();
    assert!(try_claim_alert_window(
        &slot,
        AlertClaimRequest {
            now_ms: 1_000,
            window_ms: 10_000,
            severity: AlertSeverity::Suspected,
        }
    ));
    assert!(!try_claim_alert_window(
        &slot,
        AlertClaimRequest {
            now_ms: 2_000,
            window_ms: 10_000,
            severity: AlertSeverity::Suspected,
        }
    ));
    assert!(try_claim_alert_window(
        &slot,
        AlertClaimRequest {
            now_ms: 3_000,
            window_ms: 10_000,
            severity: AlertSeverity::Definite,
        }
    ));
    assert!(!try_claim_alert_window(
        &slot,
        AlertClaimRequest {
            now_ms: 4_000,
            window_ms: 10_000,
            severity: AlertSeverity::Definite,
        }
    ));
}

#[test]
fn estimate_compressed_bytes_distinguishes_zero_short_compressible_and_high_entropy() {
    assert_eq!(estimate_compressed_bytes(0, b"anything"), 0);
    assert_eq!(estimate_compressed_bytes(100, b"short"), 50);

    let repeated = vec![b'A'; 1024];
    assert_eq!(estimate_compressed_bytes(10_000, &repeated), 6_500);

    let mut high_entropy = Vec::with_capacity(1024);
    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..1024 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        high_entropy.push((state >> 56) as u8);
    }
    assert_eq!(estimate_compressed_bytes(10_000, &high_entropy), 10_000);
}
