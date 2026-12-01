use crate::support::create_store;
use model::io::{Class, with_class};
use std::{
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use volume::{Error, Limits, Store};

fn wait_for_queue(store: &Store, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while store.commit_queue_stats().waiting != count {
        assert!(Instant::now() < deadline, "queued writer did not register");
        thread::yield_now();
    }
}

#[test]
fn commit_queue_enforces_class_fairness_limits_timeouts_and_drain() {
    let directory = tempfile::tempdir().unwrap();
    let store = create_store(
        &directory.path().join("pool"),
        32 * 1024 * 1024,
        Limits {
            max_write_waiters: 7,
            ..Limits::default()
        },
    );
    assert!(!store.commit_queue_stats().enabled);
    let held = store.begin_write().unwrap();
    assert!(matches!(
        store.enable_commit_queue(),
        Err(Error::Conflict(_))
    ));
    drop(held);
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
        let (owner, sent) = (store.clone(), sent.clone());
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
                matches!(denied, Err(Error::ResourceExhausted(m)) if m.contains("limit"))
                    && store.commit_queue_stats().waiting == 2
            );
        }
    }
    drop(held);
    let started: Vec<_> = (0..4)
        .map(|_| order.recv_timeout(Duration::from_secs(5)).unwrap())
        .collect();
    assert_eq!(started, [2, 0, 3, 1]);
    for w in workers {
        w.join().unwrap();
    }
    let stats = store.commit_queue_stats();
    assert_eq!(
        (
            stats.peak_waiting,
            stats.waiting,
            stats.classes[Class::S3 as usize].started,
            stats.classes[Class::S3 as usize].denied
        ),
        (4, 0, 2, 1)
    );
    for id in 0..4 {
        assert_eq!(store.get(&[id]).unwrap().unwrap().as_slice(), b"committed");
    }

    let held = store.begin_write().unwrap();
    let expired = with_class(Class::S3, || {
        store.begin_write_wait(Duration::from_millis(10))
    });
    assert!(
        matches!(expired, Err(Error::ResourceExhausted(m)) if m.contains("timed out"))
            && store.activity().write_waiters == 0
    );
    let owner = store.clone();
    let queued = thread::spawn(move || {
        with_class(Class::Block, || {
            assert!(
                matches!(owner.begin_write_wait(Duration::from_secs(3)), Err(Error::ResourceExhausted(m)) if m.contains("draining"))
            )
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
    assert_eq!(store.commit_queue_stats().waiting, 0);
}
