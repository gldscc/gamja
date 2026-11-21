use model::io::{Class, with_class};
use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use volume::{Error, Limits, Store, device::Group};

fn wait_for_queue(store: &Store, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while store.commit_queue_stats().waiting != count {
        assert!(Instant::now() < deadline, "queued writer did not register");
        thread::yield_now();
    }
}

#[test]
fn busy_class_leaves_admission_room_and_dispatches_current_classes_fairly() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::new(
        Group::create_image(directory.path().join("pool"), 32 * 1024 * 1024).unwrap(),
        Limits {
            max_write_waiters: 7,
            ..Limits::default()
        },
    )
    .unwrap();
    assert!(!store.commit_queue_stats().enabled);
    store.enable_commit_queue().unwrap();
    let held = store.begin_write().unwrap();
    let (sent, order) = mpsc::channel();
    let mut workers = Vec::new();
    for (id, class) in [
        (0, Class::S3),
        (1, Class::S3),
        (2, Class::Block),
        (3, Class::Nfs),
    ] {
        let owner = store.clone();
        let sent = sent.clone();
        workers.push(thread::spawn(move || {
            with_class(class, || {
                let mut tx = owner.begin_write_wait(Duration::from_secs(5)).unwrap();
                tx.put(&[id], b"committed").unwrap();
                sent.send(id).unwrap();
                tx.commit().unwrap();
            })
        }));
        wait_for_queue(&store, workers.len());
        if id == 1 {
            let denied = with_class(Class::S3, || store.begin_write_wait(Duration::from_secs(1)));
            assert!(
                matches!(denied, Err(Error::ResourceExhausted(message)) if message.contains("limit"))
            );
            assert_eq!(store.commit_queue_stats().waiting, 2);
        }
    }
    drop(held);
    let started: Vec<_> = (0..4)
        .map(|_| order.recv_timeout(Duration::from_secs(5)).unwrap())
        .collect();
    assert_eq!(started, [2, 0, 3, 1]);
    for worker in workers {
        worker.join().unwrap();
    }
    let stats = store.commit_queue_stats();
    assert_eq!(stats.peak_waiting, 4);
    assert_eq!(stats.waiting, 0);
    assert_eq!(stats.classes[Class::S3 as usize].started, 2);
    assert_eq!(stats.classes[Class::S3 as usize].denied, 1);
    assert_eq!(stats.classes[Class::S3 as usize].peak_waiting, 2);
    assert!(stats.classes[Class::S3 as usize].wait_ns > 0);
    for id in 0..4 {
        assert_eq!(store.get(&[id]).unwrap().unwrap().as_slice(), b"committed");
    }
}

#[test]
fn timeout_and_drain_remove_tickets_without_running_a_transaction() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::new(
        Group::create_image(directory.path().join("pool"), 32 * 1024 * 1024).unwrap(),
        Limits {
            max_write_waiters: 1,
            ..Limits::default()
        },
    )
    .unwrap();
    let held = store.begin_write().unwrap();
    assert!(matches!(
        store.enable_commit_queue(),
        Err(Error::Conflict(_))
    ));
    drop(held);
    store.enable_commit_queue().unwrap();
    let held = store.begin_write().unwrap();
    let expired = with_class(Class::S3, || {
        store.begin_write_wait(Duration::from_millis(10))
    });
    assert!(
        matches!(expired, Err(Error::ResourceExhausted(message)) if message.contains("timed out"))
    );
    assert_eq!(store.activity().write_waiters, 0);
    let owner = store.clone();
    let queued = thread::spawn(move || {
        with_class(Class::Block, || {
            assert!(
                matches!(owner.begin_write_wait(Duration::from_secs(3)), Err(Error::ResourceExhausted(message)) if message.contains("draining"))
            );
        })
    });
    wait_for_queue(&store, 1);
    assert!(matches!(
        store.drain(Duration::ZERO),
        Err(Error::ResourceExhausted(_))
    ));
    queued.join().unwrap();
    drop(held);
    store.drain(Duration::from_secs(1)).unwrap();
    let stats = store.commit_queue_stats();
    assert_eq!(stats.waiting, 0);
    for class in [Class::S3, Class::Block] {
        let row = stats.classes[class as usize];
        assert_eq!((row.queued, row.started, row.denied), (1, 0, 1));
        assert!(row.wait_ns > 0);
    }
}
