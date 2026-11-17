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

#[test]
fn slow_consumer_recycles_only_after_last_bytes_slice_drops() {
    let (mut writer, mut receiver) = channel(CONFIG, 3 * 4096, None).unwrap();
    let (sent, written) = mpsc::channel();
    let producer = thread::spawn(move || {
        for byte in 1..=3 {
            writer.write_all(&vec![byte; 4096]).unwrap();
            sent.send(byte).unwrap();
        }
        writer.finish(Ok(()));
    });
    assert_eq!(written.recv().unwrap(), 1);
    assert_eq!(written.recv().unwrap(), 2);
    let first = receiver.blocking_recv().unwrap().unwrap();
    let first_address = first.as_ptr();
    let retained = first.slice(1..);
    let second = receiver.blocking_recv().unwrap().unwrap();
    assert_ne!(first_address, second.as_ptr());
    drop(first);
    assert!(written.recv_timeout(Duration::from_millis(30)).is_err());
    drop(retained);
    assert_eq!(written.recv_timeout(Duration::from_secs(1)).unwrap(), 3);
    let third = receiver.blocking_recv().unwrap().unwrap();
    assert_eq!(
        third.as_ptr(),
        first_address,
        "the released payload allocation is reused"
    );
    assert_eq!(third.as_ref(), vec![3; 4096]);
    assert_eq!(second.as_ref(), vec![2; 4096]);
    assert!(receiver.blocking_recv().is_none());
    producer.join().unwrap();
}

#[test]
fn dropping_consumer_wakes_producer_without_allocating_an_extra_payload() {
    let (mut writer, mut receiver) = channel(CONFIG, 3 * 4096, None).unwrap();
    let (ready, started) = mpsc::channel();
    let producer = thread::spawn(move || {
        writer.write_all(&vec![1; 8192]).unwrap();
        ready.send(()).unwrap();
        writer.write_all(&vec![2; 4096]).unwrap_err().kind()
    });
    started.recv().unwrap();
    let retained = receiver.blocking_recv().unwrap().unwrap();
    let started = Instant::now();
    drop(receiver);
    assert_eq!(producer.join().unwrap(), std::io::ErrorKind::BrokenPipe);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "cancellation must wake the pool waiter"
    );
    assert_eq!(retained.as_ref(), vec![1; 4096]);
}

struct Lease(Arc<AtomicUsize>);
impl Drop for Lease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
#[tokio::test]
async fn reservation_survives_receiver_eof_and_last_network_bytes_clone() {
    let live = Arc::new(AtomicUsize::new(0));
    let charged = Arc::new(Mutex::new(Vec::new()));
    let counter = live.clone();
    let charges = charged.clone();
    let reserve: Arc<MemoryReserve> = Arc::new(move |bytes| {
        charges.lock().unwrap().push(bytes);
        counter.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Lease(counter.clone())))
    });
    let (mut writer, mut receiver) = channel(CONFIG, 1, Some(&reserve)).unwrap();
    let producer = thread::spawn(move || {
        writer.write_all(b"a").unwrap();
        writer.finish(Ok(()));
    });
    let bytes = receiver.recv().await.unwrap().unwrap();
    let network_clone = bytes.clone();
    assert!(receiver.recv().await.is_none());
    drop(receiver);
    producer.join().unwrap();
    drop(bytes);
    assert_eq!(live.load(Ordering::SeqCst), 1);
    drop(network_clone);
    assert_eq!(live.load(Ordering::SeqCst), 0);
    assert_eq!(*charged.lock().unwrap(), [1 + 256 + 4096]);
}

#[test]
fn one_buffer_reader_progresses_and_checks_truncated_or_oversized_input() {
    let config = Config {
        buffer_count: 1,
        ..CONFIG
    };
    let (mut writer, receiver) = channel(config, 3 * 4096, None).unwrap();
    let producer = thread::spawn(move || {
        for byte in 1..=3 {
            writer.write_all(&vec![byte; 4096]).unwrap();
        }
        writer.finish(Ok(()));
    });
    let mut reader = receiver.into_reader();
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();
    producer.join().unwrap();
    assert_eq!(out, [vec![1; 4096], vec![2; 4096], vec![3; 4096]].concat());
    for (input, expected) in [(b"ab".as_slice(), 3), (b"abcd".as_slice(), 3)] {
        let (mut writer, receiver) = channel(config, expected, None).unwrap();
        let input = input.to_vec();
        let producer = thread::spawn(move || {
            let _ = writer.write_all(&input);
        });
        assert!(receiver.into_reader().read_to_end(&mut Vec::new()).is_err());
        producer.join().unwrap();
    }
}

#[test]
fn zero_length_needs_no_payload_reservation_and_invalid_limits_fail_before_reserve() {
    let reserve: Arc<MemoryReserve> = Arc::new(|_| panic!("must not reserve"));
    let (mut writer, mut receiver) = channel(CONFIG, 0, Some(&reserve)).unwrap();
    assert_eq!(writer.write(b"").unwrap(), 0);
    drop(writer);
    assert!(receiver.blocking_recv().is_none());
    assert!(
        channel(
            Config {
                buffer_count: 9,
                ..CONFIG
            },
            1,
            Some(&reserve)
        )
        .is_err()
    );
    assert_eq!(
        CONFIG.reservation_bytes_for(4096).unwrap(),
        4096 + 256 + 4096
    );
}

#[test]
fn admission_failure_propagates_before_any_producer_or_buffer_is_created() {
    let reserve: Arc<MemoryReserve> =
        Arc::new(|_| Err(Error::ResourceExhausted("test quota".into())));
    assert!(matches!(
        channel(CONFIG, 8192, Some(&reserve)),
        Err(Error::ResourceExhausted(_))
    ));
}

#[tokio::test]
async fn many_frames_reuse_only_the_configured_payload_allocations() {
    let (mut writer, mut receiver) = channel(CONFIG, 1024 * 4096, None).unwrap();
    let producer = thread::spawn(move || {
        for frame in 0..1024 {
            writer.write_all(&[frame as u8; 4096]).unwrap();
        }
        writer.finish(Ok(()));
    });
    let mut allocations = std::collections::HashSet::new();
    let mut frames = 0;
    while let Some(bytes) = receiver.recv().await {
        let bytes = bytes.unwrap();
        allocations.insert(bytes.as_ptr() as usize);
        assert!(bytes.iter().all(|byte| *byte == frames as u8));
        frames += 1;
    }
    producer.join().unwrap();
    assert_eq!(frames, 1024);
    assert!(allocations.len() <= CONFIG.buffer_count);
}
