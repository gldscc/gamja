use super::*;
use std::{
    io::Read,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};
const CONFIG: crate::Config = crate::Config {
    buffer_bytes: 4096,
    buffer_count: 2,
};
struct Lease(Arc<AtomicUsize>);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[test]
fn one_two_three_frames_and_one_slot_progress_with_terminal_held() {
    for count in 1..=2 {
        for frames in 1..=3 {
            let (mut writer, receiver) = crate::frame_channel(
                crate::Config {
                    buffer_count: count,
                    ..CONFIG
                },
                frames * 4096,
                None,
            )
            .unwrap();
            let producer = thread::spawn(move || {
                for n in 0..frames {
                    let credit = writer.reserve_credit().unwrap();
                    writer
                        .push(credit, Bytes::from(vec![n as u8; 4096]))
                        .unwrap();
                }
                writer.finish(Ok(()));
            });
            let mut data = Vec::new();
            receiver.into_reader().read_to_end(&mut data).unwrap();
            producer.join().unwrap();
            assert_eq!(data.len(), frames as usize * 4096);
            for (n, chunk) in data.chunks(4096).enumerate() {
                assert!(chunk.iter().all(|b| *b == n as u8));
            }
        }
    }
}
#[test]
fn final_frame_is_not_visible_until_terminal_success_or_on_panic() {
    for mode in 0..3 {
        let (mut writer, mut receiver) = crate::frame_channel(CONFIG, 8192, None).unwrap();
        let (ready, ready_rx) = mpsc::channel();
        let (go, go_rx) = mpsc::channel();
        let producer = thread::spawn(move || {
            for _ in 0..2 {
                let credit = writer.reserve_credit().unwrap();
                writer.push(credit, Bytes::from_static(&[7; 4096])).unwrap();
            }
            ready.send(()).unwrap();
            go_rx.recv().unwrap();
            match mode {
                0 => writer.finish(Ok(())),
                1 => writer.finish(Err(io::Error::other("terminal digest mismatch"))),
                _ => panic!("source panic"),
            }
        });
        ready_rx.recv().unwrap();
        let first = receiver.blocking_recv().unwrap().unwrap();
        assert_eq!(first.len(), 4096);
        drop(first);
        go.send(()).unwrap();
        let final_frame = receiver.blocking_recv().unwrap();
        if mode == 0 {
            assert_eq!(final_frame.unwrap().len(), 4096);
            assert!(receiver.blocking_recv().is_none());
        } else {
            assert!(final_frame.is_err());
        }
        assert_eq!(producer.join().is_err(), mode == 2);
    }
}
#[test]
fn clone_keeps_credit_and_reservation_and_cancel_wakes_waiter() {
    let live = Arc::new(AtomicUsize::new(0));
    let charges = Arc::new(Mutex::new(Vec::new()));
    let c = live.clone();
    let ch = charges.clone();
    let reserve: Arc<crate::MemoryReserve> = Arc::new(move |bytes| {
        ch.lock().unwrap().push(bytes);
        c.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Lease(c.clone())))
    });
    let (mut writer, mut receiver) = crate::frame_channel(CONFIG, 12288, Some(&reserve)).unwrap();
    let (ready, rx) = mpsc::channel();
    let producer = thread::spawn(move || {
        for _ in 0..2 {
            let c = writer.reserve_credit().unwrap();
            writer.push(c, Bytes::from_static(&[2; 4096])).unwrap();
        }
        ready.send(()).unwrap();
        writer.reserve_credit().is_err()
    });
    rx.recv().unwrap();
    let one = receiver.blocking_recv().unwrap().unwrap();
    let clone = one.slice(1..);
    drop(one);
    drop(receiver);
    assert!(producer.join().unwrap());
    assert_eq!(live.load(Ordering::SeqCst), 1);
    assert_eq!(clone[0], 2);
    drop(clone);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert_eq!(*charges.lock().unwrap(), [2 * 256 + 4096]);
}
#[test]
fn copy_fallback_has_two_reusable_payloads_and_final_clone_holds_both_leases() {
    let live = Arc::new(AtomicUsize::new(0));
    let c = live.clone();
    let reserve: Arc<crate::MemoryReserve> = Arc::new(move |_| {
        c.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Lease(c.clone())))
    });
    let (mut writer, mut receiver) =
        crate::frame_channel(CONFIG, 32 * 4096, Some(&reserve)).unwrap();
    let producer = thread::spawn(move || {
        let mut output = contracts::frames::CopyWriter(&mut writer);
        for n in 0..32 {
            std::io::Write::write_all(&mut output, &[n; 4096]).unwrap();
        }
        writer.finish(Ok(()));
    });
    let mut addresses = std::collections::HashSet::new();
    let mut last = None;
    for n in 0..32 {
        let bytes = receiver.blocking_recv().unwrap().unwrap();
        assert!(bytes.iter().all(|b| *b == n));
        addresses.insert(bytes.as_ptr() as usize);
        if n == 31 {
            last = Some(bytes.clone());
        }
    }
    assert!(receiver.blocking_recv().is_none());
    drop(receiver);
    producer.join().unwrap();
    assert!(addresses.len() <= 2);
    assert_eq!(live.load(Ordering::SeqCst), 2);
    drop(last);
    assert_eq!(live.load(Ordering::SeqCst), 0);
}
#[test]
fn direct_fill_publishes_the_same_loan_and_cancel_releases_the_waiter() {
    let live = Arc::new(AtomicUsize::new(0));
    let count = live.clone();
    let reserve: Arc<crate::MemoryReserve> = Arc::new(move |_| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Lease(count.clone())))
    });
    let (mut writer, mut receiver) = crate::frame_channel(
        crate::Config {
            buffer_count: 1,
            ..CONFIG
        },
        8192,
        Some(&reserve),
    )
    .unwrap();
    let (address, filled) = mpsc::channel();
    let producer = thread::spawn(move || {
        assert!(
            writer
                .try_fill_frame(8192, &mut |_| panic!("oversized fill ran"))
                .is_none()
        );
        let failed = writer
            .try_fill_frame(4096, &mut |out| {
                out[0] = 0x99;
                Err(Error::Corruption("short frame".into()))
            })
            .unwrap();
        assert!(matches!(failed, Err(Error::Corruption(_))));
        writer
            .try_fill_frame(4096, &mut |out| {
                address.send(out.as_mut_ptr() as usize).unwrap();
                out.fill(0x37);
                Ok(())
            })
            .unwrap()
            .unwrap();
        writer
            .try_fill_frame(4096, &mut |_| panic!("canceled fill ran"))
            .unwrap()
            .unwrap_err()
    });
    let bytes = receiver.blocking_recv().unwrap().unwrap();
    assert_eq!(bytes.as_ptr() as usize, filled.recv().unwrap());
    assert!(bytes.iter().all(|&byte| byte == 0x37));
    drop(receiver);
    assert!(
        matches!(producer.join().unwrap(), Error::Io(error) if error.kind() == io::ErrorKind::BrokenPipe)
    );
    assert_eq!(live.load(Ordering::SeqCst), 2);
    drop(bytes);
    assert_eq!(live.load(Ordering::SeqCst), 0);
}

#[test]
fn foreign_credit_rejected_and_small_range_adapts_without_payload_allocation() {
    let (mut a, _ra) = crate::frame_channel(CONFIG, 1, None).unwrap();
    let (mut b, _rb) = crate::frame_channel(CONFIG, 1, None).unwrap();
    let c = a.reserve_credit().unwrap();
    assert!(b.push(c, Bytes::from_static(b"x")).is_err());
    assert_eq!(a.frame_bytes(), 1);
    let (mut writer, receiver) = crate::frame_channel(CONFIG, 4096, None).unwrap();
    let producer = thread::spawn(move || {
        let c = writer.reserve_credit().unwrap();
        writer.push(c, Bytes::from_static(&[0; 4096])).unwrap();
        writer.finish(Err(io::Error::other("bad terminal")));
    });
    assert!(receiver.into_reader().read_to_end(&mut Vec::new()).is_err());
    producer.join().unwrap();
}
#[test]
fn body_admission_is_held_until_both_actual_producer_exit_and_last_frame_clone() {
    let live = Arc::new(AtomicUsize::new(1));
    let (mut writer, receiver) = crate::frame_channel(CONFIG, 4096, None).unwrap();
    let completion = writer
        .hold_until_last_frame(Box::new(Lease(live.clone())))
        .unwrap();
    let (go, go_rx) = mpsc::channel();
    let (ready, ready_rx) = mpsc::channel();
    let producer = thread::spawn(move || {
        let _completion = completion;
        let mut writer = writer;
        let c = writer.reserve_credit().unwrap();
        writer.push(c, Bytes::from_static(&[0; 4096])).unwrap();
        ready.send(()).unwrap();
        go_rx.recv().unwrap();
        writer.finish(Ok(()));
    });
    ready_rx.recv().unwrap();
    drop(receiver);
    assert_eq!(
        live.load(Ordering::SeqCst),
        1,
        "cancel cannot return a running producer's admission"
    );
    go.send(()).unwrap();
    producer.join().unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 0);
    let live = Arc::new(AtomicUsize::new(1));
    let (mut writer, mut receiver) = crate::frame_channel(CONFIG, 4096, None).unwrap();
    let completion = writer
        .hold_until_last_frame(Box::new(Lease(live.clone())))
        .unwrap();
    let producer = thread::spawn(move || {
        let _completion = completion;
        let mut writer = writer;
        let c = writer.reserve_credit().unwrap();
        writer.push(c, Bytes::from_static(&[0; 4096])).unwrap();
        writer.finish(Ok(()));
    });
    let b = receiver.blocking_recv().unwrap().unwrap();
    let retained = b.clone();
    drop(b);
    assert!(receiver.blocking_recv().is_none());
    drop(receiver);
    producer.join().unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 1);
    drop(retained);
    assert_eq!(live.load(Ordering::SeqCst), 0);
}

#[test]
fn empty_receiver_does_not_retain_admission_but_last_clone_does_and_data_drops_first() {
    struct Data {
        bytes: [u8; 4096],
        live: Arc<AtomicUsize>,
    }
    impl AsRef<[u8]> for Data {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }
    impl Drop for Data {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }
    struct Admission {
        live: Arc<AtomicUsize>,
        data: Arc<AtomicUsize>,
    }
    impl Drop for Admission {
        fn drop(&mut self) {
            assert_eq!(
                self.data.load(Ordering::SeqCst),
                0,
                "data ownership must end before admission returns"
            );
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let live = Arc::new(AtomicUsize::new(1));
    let data = Arc::new(AtomicUsize::new(1));
    let (mut writer, mut receiver) = crate::frame_channel(CONFIG, 4096, None).unwrap();
    let completion = writer
        .hold_until_last_frame(Box::new(Admission {
            live: live.clone(),
            data: data.clone(),
        }))
        .unwrap();
    let producer = thread::spawn(move || {
        let _completion = completion;
        let mut writer = writer;
        let credit = writer.reserve_credit().unwrap();
        writer
            .push(
                credit,
                Bytes::from_owner(Data {
                    bytes: [7; 4096],
                    live: data,
                }),
            )
            .unwrap();
        writer.finish(Ok(()));
    });
    let bytes = receiver.blocking_recv().unwrap().unwrap();
    let last_clone = bytes.slice(1..);
    drop(bytes);
    assert!(receiver.blocking_recv().is_none());
    producer.join().unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 1);
    drop(last_clone);
    assert_eq!(
        live.load(Ordering::SeqCst),
        0,
        "an empty Receiver still exists, but is not source work"
    );
    assert!(receiver.blocking_recv().is_none());
}

#[test]
fn finish_before_actual_job_cleanup_does_not_release_admission() {
    let live = Arc::new(AtomicUsize::new(1));
    let (mut writer, mut receiver) = crate::frame_channel(CONFIG, 4096, None).unwrap();
    let completion = writer
        .hold_until_last_frame(Box::new(Lease(live.clone())))
        .unwrap();
    let (ready, ready_rx) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let producer = thread::spawn(move || {
        let _completion = completion;
        let mut writer = writer;
        let credit = writer.reserve_credit().unwrap();
        writer.push(credit, Bytes::from_static(&[8; 4096])).unwrap();
        writer.finish(Ok(()));
        ready.send(()).unwrap();
        release_rx.recv().unwrap(); // actual source-job cleanup is deliberately still active.
    });
    ready_rx.recv().unwrap();
    drop(receiver.blocking_recv().unwrap().unwrap());
    assert!(receiver.blocking_recv().is_none());
    assert_eq!(live.load(Ordering::SeqCst), 1);
    release.send(()).unwrap();
    producer.join().unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert!(receiver.blocking_recv().is_none());
}

#[test]
fn terminal_error_or_panic_releases_after_the_remaining_frame_without_receiver_drop() {
    for panic in [false, true] {
        let live = Arc::new(AtomicUsize::new(1));
        let (mut writer, mut receiver) = crate::frame_channel(CONFIG, 8192, None).unwrap();
        let completion = writer
            .hold_until_last_frame(Box::new(Lease(live.clone())))
            .unwrap();
        let producer = thread::spawn(move || {
            let _completion = completion;
            let mut writer = writer;
            for _ in 0..2 {
                let credit = writer.reserve_credit().unwrap();
                writer.push(credit, Bytes::from_static(&[9; 4096])).unwrap();
            }
            if panic {
                panic!("source failed during terminal cleanup");
            }
            writer.finish(Err(io::Error::other("terminal digest mismatch")));
        });
        let retained = receiver.blocking_recv().unwrap().unwrap();
        assert!(receiver.blocking_recv().unwrap().is_err());
        assert_eq!(producer.join().is_err(), panic);
        assert_eq!(live.load(Ordering::SeqCst), 1);
        drop(retained);
        assert_eq!(live.load(Ordering::SeqCst), 0);
        assert!(receiver.blocking_recv().is_none());
    }
}
