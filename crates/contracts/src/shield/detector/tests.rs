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
