//! Poison-recovering lock extension traits for `std::sync` primitives.

use std::sync::{
    LockResult, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};

/// Recover the inner guard or value from a [`LockResult`] even when poisoned.
pub trait LockExt<T> {
    /// Unwrap the lock result, recovering the inner value if a previous holder panicked.
    fn recover(self) -> T;
}

impl<T> LockExt<T> for LockResult<T> {
    fn recover(self) -> T {
        self.unwrap_or_else(PoisonError::into_inner)
    }
}

/// Poison-recovering lock extension for [`std::sync::Mutex`].
pub trait MutexExt<T: ?Sized> {
    /// Acquire the mutex, recovering the guard if a previous holder panicked.
    fn lock_or_recover(&self) -> MutexGuard<'_, T>;
}

impl<T: ?Sized> MutexExt<T> for Mutex<T> {
    fn lock_or_recover(&self) -> MutexGuard<'_, T> {
        self.lock().recover()
    }
}

/// Poison-recovering read/write extensions for [`std::sync::RwLock`].
pub trait RwLockExt<T: ?Sized> {
    /// Acquire a shared read guard, recovering if a previous writer panicked.
    fn read_or_recover(&self) -> RwLockReadGuard<'_, T>;

    /// Acquire an exclusive write guard, recovering if a previous writer panicked.
    fn write_or_recover(&self) -> RwLockWriteGuard<'_, T>;
}

impl<T: ?Sized> RwLockExt<T> for RwLock<T> {
    fn read_or_recover(&self) -> RwLockReadGuard<'_, T> {
        self.read().recover()
    }

    fn write_or_recover(&self) -> RwLockWriteGuard<'_, T> {
        self.write().recover()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn mutex_recovers_after_poison() {
        let mutex = Arc::new(Mutex::new(10u32));
        let cloned = Arc::clone(&mutex);
        let _ = std::thread::spawn(move || {
            let mut guard = cloned.lock_or_recover();
            *guard = 42;
            panic!("intentional poison");
        })
        .join();
        assert!(mutex.is_poisoned());
        assert_eq!(*mutex.lock_or_recover(), 42);
        assert_eq!(*mutex.lock().recover(), 42);
    }

    #[test]
    fn rwlock_recovers_after_poison() {
        let lock = Arc::new(RwLock::new(1u32));
        let cloned = Arc::clone(&lock);
        let _ = std::thread::spawn(move || {
            let mut guard = cloned.write_or_recover();
            *guard = 7;
            panic!("intentional poison");
        })
        .join();
        assert!(lock.is_poisoned());
        assert_eq!(*lock.read_or_recover(), 7);
        *lock.write_or_recover() = 9;
        assert_eq!(*lock.read().recover(), 9);
    }
}
