use super::*;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "lock-order violation")]
fn mutex_lock_order_inversion_panics() {
    let outer = OrderedMutex::<20, u32>::new(1);
    let inner = OrderedMutex::<10, u32>::new(2);
    let _g1 = outer.lock().unwrap();
    let _g2 = inner.lock();
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "lock-order violation")]
fn rwlock_same_level_inversion_panics() {
    let outer = OrderedRwLock::<15, u32>::new(1);
    let inner = OrderedRwLock::<15, u32>::new(2);
    let _r1 = outer.read().unwrap();
    let _r2 = inner.read();
}

#[test]
fn valid_ascending_nesting_and_condvar_wait_succeed() {
    let m1 = OrderedMutex::<10, u32>::new(1);
    let rw2 = OrderedRwLock::<20, u32>::new(2);
    let m3 = Arc::new(OrderedMutex::<30, bool>::new(false));
    let cv = Arc::new(Condvar::new());

    {
        let g1 = m1.lock().unwrap();
        let g2 = rw2.read().unwrap();
        let mut g3 = m3.lock().unwrap();
        assert_eq!(*g1, 1);
        assert_eq!(*g2, 2);
        #[cfg(debug_assertions)]
        assert_eq!(stack::current_depth(), 3);

        let (g3_after, timed_out) = wait_timeout(&cv, g3, Duration::from_millis(2)).unwrap();
        assert!(timed_out.timed_out());
        g3 = g3_after;
        #[cfg(debug_assertions)]
        assert_eq!(stack::current_depth(), 3);

        let m3_bg = m3.clone();
        let cv_bg = cv.clone();
        let handle = std::thread::spawn(move || {
            let mut flag = m3_bg.lock().unwrap();
            *flag = true;
            cv_bg.notify_one();
        });
        while !*g3 {
            g3 = wait(&cv, g3).unwrap();
        }
        assert!(*g3);
        handle.join().unwrap();

        // Out-of-order drop keeps remaining stack entries valid.
        drop(g1);
        #[cfg(debug_assertions)]
        assert_eq!(stack::current_depth(), 2);
    }

    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 0);
    // After everything drops, acquiring a lower level works cleanly.
    let low = OrderedMutex::<5, u32>::new(5);
    let _g0 = low.lock().unwrap();
}

#[test]
fn try_lock_would_block_does_not_push_stack() {
    let high_m = Arc::new(OrderedMutex::<20, ()>::new(()));
    let high_rw = Arc::new(OrderedRwLock::<25, ()>::new(()));
    let low_m = OrderedMutex::<10, u32>::new(42);

    let (tx, rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let m_bg = high_m.clone();
    let rw_bg = high_rw.clone();
    let handle = std::thread::spawn(move || {
        let _gm = m_bg.lock().unwrap();
        let _grw = rw_bg.write().unwrap();
        tx.send(()).unwrap();
        done_rx.recv().unwrap();
    });
    rx.recv().unwrap();

    assert!(matches!(high_m.try_lock(), Err(TryLockError::WouldBlock)));
    assert!(matches!(high_rw.try_read(), Err(TryLockError::WouldBlock)));
    assert!(matches!(high_rw.try_write(), Err(TryLockError::WouldBlock)));

    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 0);
    {
        let g_low = low_m.lock().unwrap();
        assert_eq!(*g_low, 42);
    }
    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 0);

    done_tx.send(()).unwrap();
    handle.join().unwrap();

    let _gm = high_m.try_lock().unwrap();
    let _grw = high_rw.try_write().unwrap();
}

#[test]
fn panic_unwind_and_poison_cleanup_restore_lock_stack() {
    let m1 = OrderedMutex::<10, u32>::new(1);
    let rw2 = OrderedRwLock::<20, u32>::new(2);

    let panicked = catch_unwind(AssertUnwindSafe(|| {
        let _g1 = m1.lock().unwrap();
        let _g2 = rw2.write().unwrap();
        panic!("boom while holding locks");
    }));
    assert!(panicked.is_err());

    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 0);

    assert!(m1.is_poisoned());
    assert!(rw2.is_poisoned());

    // Poisoned errors dropped or recovered via into_inner still keep stack balanced.
    let _ = m1.lock();
    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 0);

    {
        let _recovered_m = m1.lock().unwrap_err().into_inner();
        let _recovered_rw = rw2.read().unwrap_err().into_inner();
        #[cfg(debug_assertions)]
        assert_eq!(stack::current_depth(), 2);
    }
    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 0);

    let low = OrderedMutex::<5, u32>::new(99);
    assert_eq!(*low.lock().unwrap(), 99);
}

#[test]
fn cross_domain_same_level_and_global_ascending_nesting_succeed() {
    let domain_a = LockDomain::fresh();
    let domain_b = LockDomain::fresh();
    let global = OrderedRwLock::<5, u32>::new(5);
    let a_lock = OrderedMutex::<10, u32>::new_in(domain_a, 10);
    let b_lock = OrderedMutex::<10, u32>::new_in(domain_b, 20);
    let a_inner = OrderedMutex::<20, u32>::new_in(domain_a, 30);

    let _g = global.read().unwrap();
    let _a = a_lock.lock().unwrap();
    let _b = b_lock.lock().unwrap();
    let _ai = a_inner.lock().unwrap();
    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 4);
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "lock-order violation")]
fn interleaved_same_domain_inversion_panics() {
    let domain_a = LockDomain::fresh();
    let domain_b = LockDomain::fresh();
    let a_outer = OrderedMutex::<20, u32>::new_in(domain_a, 1);
    let b_mid = OrderedMutex::<10, u32>::new_in(domain_b, 2);
    let a_inner = OrderedMutex::<10, u32>::new_in(domain_a, 3);

    let _g1 = a_outer.lock().unwrap();
    let _g2 = b_mid.lock().unwrap();
    let _g3 = a_inner.lock();
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "lock-order violation")]
fn domain_to_lower_global_level_panics() {
    let domain_a = LockDomain::fresh();
    let a_outer = OrderedMutex::<10, u32>::new_in(domain_a, 1);
    let global_inner = OrderedRwLock::<5, u32>::new(2);

    let _g1 = a_outer.lock().unwrap();
    let _g2 = global_inner.read();
}
