#![allow(clippy::disallowed_types)]
use super::*;
use std::{
    io::{Read, Write},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const CONFIG: Config = Config {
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
fn slow_consumer_recycling_cancel_wakeup_and_one_buffer_bounds() {
    let (mut w, mut rx) = channel(CONFIG, 3 * 4096, None).unwrap();
    let (sent, written) = mpsc::channel();
    let p = thread::spawn(move || {
        for b in 1..=3u8 {
            w.write_all(&vec![b; 4096]).unwrap();
            sent.send(b).unwrap();
        }
        w.finish(Ok(()));
    });
    assert_eq!((written.recv().unwrap(), written.recv().unwrap()), (1, 2));
    let f1 = rx.blocking_recv().unwrap().unwrap();
    let (addr1, ret) = (f1.as_ptr(), f1.slice(1..));
    let f2 = rx.blocking_recv().unwrap().unwrap();
    assert_ne!(addr1, f2.as_ptr());
    drop(f1);
    assert!(written.recv_timeout(Duration::from_millis(30)).is_err());
    drop(ret);
    assert_eq!(written.recv_timeout(Duration::from_secs(1)).unwrap(), 3);
    let f3 = rx.blocking_recv().unwrap().unwrap();
    assert!(f3.as_ptr() == addr1 && f3.as_ref() == vec![3; 4096] && f2.as_ref() == vec![2; 4096]);
    assert!(rx.blocking_recv().is_none());
    p.join().unwrap();

    // Cancel wakes blocked producer promptly.
    let (mut w, mut rx) = channel(CONFIG, 3 * 4096, None).unwrap();
    let (rdy, started) = mpsc::channel();
    let p = thread::spawn(move || {
        w.write_all(&vec![1; 8192]).unwrap();
        rdy.send(()).unwrap();
        w.write_all(&vec![2; 4096]).unwrap_err().kind()
    });
    started.recv().unwrap();
    let ret = rx.blocking_recv().unwrap().unwrap();
    let t0 = Instant::now();
    drop(rx);
    assert_eq!(p.join().unwrap(), std::io::ErrorKind::BrokenPipe);
    assert!(t0.elapsed() < Duration::from_secs(1) && ret.as_ref() == vec![1; 4096]);

    // 1-buffer reader progresses and rejects truncated/oversized input.
    let cfg = Config {
        buffer_count: 1,
        ..CONFIG
    };
    let (mut w, rx) = channel(cfg, 3 * 4096, None).unwrap();
    let p = thread::spawn(move || {
        for b in 1..=3u8 {
            w.write_all(&vec![b; 4096]).unwrap();
        }
        w.finish(Ok(()));
    });
    let mut out = Vec::new();
    rx.into_reader().read_to_end(&mut out).unwrap();
    p.join().unwrap();
    assert_eq!(out, [vec![1; 4096], vec![2; 4096], vec![3; 4096]].concat());
    for (inp, exp) in [(b"ab".as_slice(), 3), (b"abcd".as_slice(), 3)] {
        let (mut w, rx) = channel(cfg, exp, None).unwrap();
        let inp = inp.to_vec();
        let p = thread::spawn(move || {
            let _ = w.write_all(&inp);
        });
        assert!(rx.into_reader().read_to_end(&mut Vec::new()).is_err());
        p.join().unwrap();
    }
}

#[tokio::test]
async fn reservation_survives_eof_zero_length_invalid_limits_and_denial() {
    let (live, charged) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(Mutex::new(Vec::new())),
    );
    let (c, ch) = (live.clone(), charged.clone());
    let reserve: Arc<MemoryReserve> = Arc::new(move |bytes| {
        ch.lock().unwrap().push(bytes);
        c.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Lease(c.clone())))
    });
    let (mut w, mut rx) = channel(CONFIG, 1, Some(&reserve)).unwrap();
    let p = thread::spawn(move || {
        w.write_all(b"a").unwrap();
        w.finish(Ok(()));
    });
    let bytes = rx.recv().await.unwrap().unwrap();
    let cl = bytes.clone();
    assert!(rx.recv().await.is_none());
    drop(rx);
    p.join().unwrap();
    drop(bytes);
    assert_eq!(live.load(Ordering::SeqCst), 1);
    drop(cl);
    assert_eq!(
        (
            live.load(Ordering::SeqCst),
            charged.lock().unwrap().as_slice()
        ),
        (0, [1 + 256 + 4096].as_slice())
    );

    let no_res: Arc<MemoryReserve> = Arc::new(|_| panic!("must not reserve"));
    let (mut w, mut rx) = channel(CONFIG, 0, Some(&no_res)).unwrap();
    assert_eq!(w.write(b"").unwrap(), 0);
    drop(w);
    assert!(rx.recv().await.is_none());
    assert!(
        channel(
            Config {
                buffer_count: 9,
                ..CONFIG
            },
            1,
            Some(&no_res)
        )
        .is_err()
    );
    assert_eq!(
        CONFIG.reservation_bytes_for(4096).unwrap(),
        4096 + 256 + 4096
    );

    let exh: Arc<MemoryReserve> = Arc::new(|_| Err(Error::ResourceExhausted("quota".into())));
    assert!(matches!(
        channel(CONFIG, 8192, Some(&exh)),
        Err(Error::ResourceExhausted(_))
    ));
}

#[test]
fn pool_reservation_charges_across_lengths_modes_and_denial_order() {
    let cfg = Config {
        buffer_bytes: 4096,
        buffer_count: 4,
    };

    // Zero-length: zero charge and no reserve call for both payload and credit-only pools.
    let no_res: Arc<MemoryReserve> = Arc::new(|_| panic!("must not reserve"));
    assert_eq!(cfg.reservation_bytes_for(0).unwrap(), 0);
    assert_eq!(
        cfg.effective_for_length(0)
            .unwrap()
            .reservation_bytes(PoolCapacityMode::CreditsOnly),
        0
    );
    let _ = channel(cfg, 0, Some(&no_res)).unwrap();
    let _ = frame_channel(cfg, 0, Some(&no_res)).unwrap();

    // Invalid config fails validation before touching reserve.
    let invalid = Config {
        buffer_bytes: 1024,
        ..cfg
    };
    assert!(matches!(
        channel(invalid, 4096, Some(&no_res)),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        frame_channel(invalid, 4096, Some(&no_res)),
        Err(Error::InvalidArgument(_))
    ));

    // Exact charges across sub-buffer truncated, multi-buffer truncated final, and normal full-pool.
    let cases = [
        (1500u64, 1500 + 256 + 4096, 256 + 4096),
        (4096 + 500, 2 * (4096 + 256) + 4096, 2 * 256 + 4096),
        (16 * 4096, 4 * (4096 + 256) + 4096, 4 * 256 + 4096),
    ];
    for (expected_bytes, expected_payload, expected_credits) in cases {
        assert_eq!(
            cfg.reservation_bytes_for(expected_bytes).unwrap(),
            expected_payload
        );

        let charges = Arc::new(Mutex::new(Vec::new()));
        let ch = charges.clone();
        let record: Arc<MemoryReserve> = Arc::new(move |bytes| {
            ch.lock().unwrap().push(bytes);
            Ok(Box::new(()))
        });
        let _ = channel(cfg, expected_bytes, Some(&record)).unwrap();
        let _ = frame_channel(cfg, expected_bytes, Some(&record)).unwrap();
        assert_eq!(
            charges.lock().unwrap().as_slice(),
            &[expected_payload, expected_credits]
        );

        // Admission runs before allocation and surfaces ResourceExhausted with exact charge.
        let denied_charges = Arc::new(Mutex::new(Vec::new()));
        let dch = denied_charges.clone();
        let deny: Arc<MemoryReserve> = Arc::new(move |bytes| {
            dch.lock().unwrap().push(bytes);
            Err(Error::ResourceExhausted("quota".into()))
        });
        assert!(matches!(
            channel(cfg, expected_bytes, Some(&deny)),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            frame_channel(cfg, expected_bytes, Some(&deny)),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(
            denied_charges.lock().unwrap().as_slice(),
            &[expected_payload, expected_credits]
        );
    }
}
