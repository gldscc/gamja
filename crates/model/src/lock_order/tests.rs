use super::*;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

#[cfg(debug_assertions)]
#[test]
fn lock_order_inversions_panic() {
    for case in 0..4 {
        let res = catch_unwind(AssertUnwindSafe(|| match case {
            0 => {
                let (o, i) = (
                    OrderedMutex::<20, u32>::new(1),
                    OrderedMutex::<10, u32>::new(2),
                );
                let _g1 = o.lock().unwrap();
                let _g2 = i.lock();
            }
            1 => {
                let (o, i) = (
                    OrderedRwLock::<15, u32>::new(1),
                    OrderedRwLock::<15, u32>::new(2),
                );
                let _r1 = o.read().unwrap();
                let _r2 = i.read();
            }
            2 => {
                let (da, db) = (LockDomain::fresh(), LockDomain::fresh());
                let (a1, b, a2) = (
                    OrderedMutex::<20, u32>::new_in(da, 1),
                    OrderedMutex::<10, u32>::new_in(db, 2),
                    OrderedMutex::<10, u32>::new_in(da, 3),
                );
                let (_g1, _g2) = (a1.lock().unwrap(), b.lock().unwrap());
                let _g3 = a2.lock();
            }
            _ => {
                let a = OrderedMutex::<10, u32>::new_in(LockDomain::fresh(), 1);
                let g = OrderedRwLock::<5, u32>::new(2);
                let _g1 = a.lock().unwrap();
                let _g2 = g.read();
            }
        }));
        let msg = res.unwrap_err();
        let s = msg
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| msg.downcast_ref::<&str>().copied())
            .unwrap_or("");
        assert!(s.contains("lock-order violation"), "case {case}: {s}");
        assert_eq!(stack::current_depth(), 0);
    }
}

#[test]
fn valid_nesting_condvar_try_lock_unwind_poison_and_domains() {
    let (m1, rw2, m3, cv) = (
        OrderedMutex::<10, u32>::new(1),
        OrderedRwLock::<20, u32>::new(2),
        Arc::new(OrderedMutex::<30, bool>::new(false)),
        Arc::new(Condvar::new()),
    );
    {
        let (g1, g2, mut g3) = (m1.lock().unwrap(), rw2.read().unwrap(), m3.lock().unwrap());
        assert_eq!((*g1, *g2), (1, 2));
        #[cfg(debug_assertions)]
        assert_eq!(stack::current_depth(), 3);
        let (g3a, to) = wait_timeout(&cv, g3, Duration::from_millis(2)).unwrap();
        assert!(to.timed_out());
        g3 = g3a;
        let (m3b, cvb) = (m3.clone(), cv.clone());
        let h = std::thread::spawn(move || {
            *m3b.lock().unwrap() = true;
            cvb.notify_one();
        });
        while !*g3 {
            g3 = wait(&cv, g3).unwrap();
        }
        h.join().unwrap();
        drop(g1);
        #[cfg(debug_assertions)]
        assert_eq!(stack::current_depth(), 2);
    }
    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 0);
    let low = OrderedMutex::<5, u32>::new(5);
    drop(low.lock().unwrap());

    // try_lock WouldBlock does not push stack.
    let (hm, hrw) = (
        Arc::new(OrderedMutex::<20, ()>::new(())),
        Arc::new(OrderedRwLock::<25, ()>::new(())),
    );
    let ((tx, rx), (dtx, drx)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel());
    let (hm2, hrw2) = (hm.clone(), hrw.clone());
    let h = std::thread::spawn(move || {
        let (_a, _b) = (hm2.lock().unwrap(), hrw2.write().unwrap());
        tx.send(()).unwrap();
        drx.recv().unwrap();
    });
    rx.recv().unwrap();
    assert!(matches!(hm.try_lock(), Err(TryLockError::WouldBlock)));
    assert!(matches!(hrw.try_read(), Err(TryLockError::WouldBlock)));
    assert!(matches!(hrw.try_write(), Err(TryLockError::WouldBlock)));
    assert_eq!(*OrderedMutex::<10, u32>::new(42).lock().unwrap(), 42);
    dtx.send(()).unwrap();
    h.join().unwrap();
    assert!(hm.try_lock().is_ok() && hrw.try_write().is_ok());

    // Panic unwind + poison recovery restore stack.
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let (_a, _b) = (m1.lock().unwrap(), rw2.write().unwrap());
            panic!("boom");
        }))
        .is_err()
    );
    assert!(m1.is_poisoned() && rw2.is_poisoned());
    let _ = m1.lock();
    {
        let (_a, _b) = (
            m1.lock().unwrap_err().into_inner(),
            rw2.read().unwrap_err().into_inner(),
        );
        #[cfg(debug_assertions)]
        assert_eq!(stack::current_depth(), 2);
    }
    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 0);

    // Cross-domain same-level + global ascending nesting.
    let (da, db) = (LockDomain::fresh(), LockDomain::fresh());
    let (g, a, b, ai) = (
        OrderedRwLock::<5, u32>::new(5),
        OrderedMutex::<10, u32>::new_in(da, 10),
        OrderedMutex::<10, u32>::new_in(db, 20),
        OrderedMutex::<20, u32>::new_in(da, 30),
    );
    let (_g, _a, _b, _ai) = (
        g.read().unwrap(),
        a.lock().unwrap(),
        b.lock().unwrap(),
        ai.lock().unwrap(),
    );
    #[cfg(debug_assertions)]
    assert_eq!(stack::current_depth(), 4);
}
