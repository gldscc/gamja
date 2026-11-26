//! Compile-time lock-level wrappers with debug-only strict ascending hierarchy checks.

use std::{
    fmt,
    ops::{Deref, DerefMut},
    sync::{
        Condvar, LockResult, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard,
        RwLockWriteGuard, TryLockError, TryLockResult, WaitTimeoutResult,
    },
    time::Duration,
};

#[cfg(debug_assertions)]
use std::sync::atomic::{AtomicU64, Ordering};

/// Lock-ordering domain identifying an independent resource instance (e.g. one `volume::Store`).
///
/// [`LockDomain::GLOBAL`] (`0`) participates in ordering checks against all domains. Distinct
/// nonzero domains created by [`LockDomain::fresh`] enforce strict ascending level checks within
/// the same domain (and against [`LockDomain::GLOBAL`]) while allowing same-level acquisition
/// across independent instances. Zero-sized and zero-cost in non-debug builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LockDomain {
    #[cfg(debug_assertions)]
    id: u64,
}

impl LockDomain {
    /// Global domain checked against all locks on the current thread.
    pub const GLOBAL: Self = Self {
        #[cfg(debug_assertions)]
        id: 0,
    };

    /// Allocate a fresh nonzero domain for an independent lock-owning instance.
    pub fn fresh() -> Self {
        #[cfg(debug_assertions)]
        {
            static NEXT_DOMAIN: AtomicU64 = AtomicU64::new(1);
            let id = NEXT_DOMAIN.fetch_add(1, Ordering::Relaxed);
            assert!(id != 0, "LockDomain counter wrapped");
            Self { id }
        }
        #[cfg(not(debug_assertions))]
        {
            Self {}
        }
    }

    #[cfg(debug_assertions)]
    const fn raw_id(self) -> u64 {
        self.id
    }
}

impl Default for LockDomain {
    fn default() -> Self {
        Self::GLOBAL
    }
}

#[cfg(debug_assertions)]
mod stack {
    use std::cell::RefCell;

    thread_local! {
        static HELD_LEVELS: RefCell<Vec<(u64, u8)>> = const { RefCell::new(Vec::new()) };
    }

    fn conflict_in(levels: &[(u64, u8)], domain: u64, level: u8) -> Option<(u64, u8)> {
        levels
            .iter()
            .rev()
            .copied()
            .find(|&(held_domain, held_level)| {
                (held_domain == domain || held_domain == 0 || domain == 0) && held_level >= level
            })
    }

    pub(super) fn assert_ascending(domain: u64, level: u8) {
        let conflict = HELD_LEVELS
            .try_with(|levels| conflict_in(&levels.borrow(), domain, level))
            .ok()
            .flatten();
        if let Some((outer_domain, outer_level)) = conflict {
            panic!(
                "lock-order violation: attempted to acquire level {level} (domain {domain}) while holding level {outer_level} (domain {outer_domain})"
            );
        }
    }

    pub(super) fn push(domain: u64, level: u8) {
        let _ = HELD_LEVELS.try_with(|levels| {
            let mut levels = levels.borrow_mut();
            if let Some((outer_domain, outer_level)) = conflict_in(&levels, domain, level) {
                panic!(
                    "lock-order violation: attempted to acquire level {level} (domain {domain}) while holding level {outer_level} (domain {outer_domain})"
                );
            }
            levels.push((domain, level));
        });
    }

    pub(super) fn pop(domain: u64, level: u8) {
        let _ = HELD_LEVELS.try_with(|levels| {
            let mut levels = levels.borrow_mut();
            if levels.last() == Some(&(domain, level)) {
                levels.pop();
            } else if let Some(index) = levels.iter().rposition(|&(held_domain, held_level)| {
                held_domain == domain && held_level == level
            }) {
                levels.remove(index);
            }
        });
    }

    #[cfg(test)]
    pub(super) fn current_depth() -> usize {
        HELD_LEVELS.with(|levels| levels.borrow().len())
    }
}

/// Mutex tagged with a static lock-order `LEVEL` (`0..=255`, strictly ascending per thread/domain).
pub struct OrderedMutex<const LEVEL: u8, T: ?Sized> {
    #[cfg(debug_assertions)]
    domain: u64,
    inner: Mutex<T>,
}

impl<const LEVEL: u8, T> OrderedMutex<LEVEL, T> {
    pub const fn new(value: T) -> Self {
        Self::new_in(LockDomain::GLOBAL, value)
    }

    pub const fn new_in(domain: LockDomain, value: T) -> Self {
        #[cfg(not(debug_assertions))]
        let _ = domain;
        Self {
            #[cfg(debug_assertions)]
            domain: domain.raw_id(),
            inner: Mutex::new(value),
        }
    }

    pub fn into_inner(self) -> LockResult<T> {
        self.inner.into_inner()
    }
}

impl<const LEVEL: u8, T: ?Sized> OrderedMutex<LEVEL, T> {
    fn domain_id(&self) -> u64 {
        #[cfg(debug_assertions)]
        {
            self.domain
        }
        #[cfg(not(debug_assertions))]
        {
            0
        }
    }

    pub fn lock(&self) -> LockResult<OrderedMutexGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.lock() {
            Ok(guard) => Ok(OrderedMutexGuard::from_inner(domain, guard)),
            Err(poison) => Err(PoisonError::new(OrderedMutexGuard::from_inner(
                domain,
                poison.into_inner(),
            ))),
        }
    }

    pub fn try_lock(&self) -> TryLockResult<OrderedMutexGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.try_lock() {
            Ok(guard) => Ok(OrderedMutexGuard::from_inner(domain, guard)),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
            Err(TryLockError::Poisoned(poison)) => Err(TryLockError::Poisoned(PoisonError::new(
                OrderedMutexGuard::from_inner(domain, poison.into_inner()),
            ))),
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    pub fn get_mut(&mut self) -> LockResult<&mut T> {
        self.inner.get_mut()
    }
}

impl<const LEVEL: u8, T: Default> Default for OrderedMutex<LEVEL, T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<const LEVEL: u8, T> From<T> for OrderedMutex<LEVEL, T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<const LEVEL: u8, T: ?Sized + fmt::Debug> fmt::Debug for OrderedMutex<LEVEL, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrderedMutex")
            .field("level", &LEVEL)
            .field("inner", &&self.inner)
            .finish()
    }
}

/// RAII guard for [`OrderedMutex`].
pub struct OrderedMutexGuard<'a, const LEVEL: u8, T: ?Sized + 'a> {
    #[cfg(debug_assertions)]
    domain: u64,
    #[cfg(debug_assertions)]
    inner: Option<MutexGuard<'a, T>>,
    #[cfg(not(debug_assertions))]
    inner: MutexGuard<'a, T>,
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> OrderedMutexGuard<'a, LEVEL, T> {
    fn from_inner(_domain: u64, guard: MutexGuard<'a, T>) -> Self {
        #[cfg(debug_assertions)]
        {
            stack::push(_domain, LEVEL);
            Self {
                domain: _domain,
                inner: Some(guard),
            }
        }
        #[cfg(not(debug_assertions))]
        {
            Self { inner: guard }
        }
    }

    /// Wait on `condvar`, preserving the current thread's lock-order stack slot across the wait.
    pub fn wait(self, condvar: &Condvar) -> LockResult<Self>
    where
        T: Sized,
    {
        wait(condvar, self)
    }

    /// Wait with timeout on `condvar`, preserving the current thread's lock-order stack slot.
    pub fn wait_timeout(
        self,
        condvar: &Condvar,
        dur: Duration,
    ) -> LockResult<(Self, WaitTimeoutResult)>
    where
        T: Sized,
    {
        wait_timeout(condvar, self, dur)
    }
}

#[cfg(debug_assertions)]
impl<'a, const LEVEL: u8, T: ?Sized + 'a> Drop for OrderedMutexGuard<'a, LEVEL, T> {
    fn drop(&mut self) {
        drop(self.inner.take());
        stack::pop(self.domain, LEVEL);
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> Deref for OrderedMutexGuard<'a, LEVEL, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        #[cfg(debug_assertions)]
        {
            self.inner
                .as_ref()
                .expect("OrderedMutexGuard accessed without inner guard")
        }
        #[cfg(not(debug_assertions))]
        {
            &self.inner
        }
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> DerefMut for OrderedMutexGuard<'a, LEVEL, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        #[cfg(debug_assertions)]
        {
            self.inner
                .as_mut()
                .expect("OrderedMutexGuard accessed without inner guard")
        }
        #[cfg(not(debug_assertions))]
        {
            &mut self.inner
        }
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Debug + 'a> fmt::Debug
    for OrderedMutexGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Display + 'a> fmt::Display
    for OrderedMutexGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}

/// Wait on `condvar` using an [`OrderedMutexGuard`], preserving the lock-order stack slot
/// across the wait without popping or false-repushing.
pub fn wait<'a, const LEVEL: u8, T>(
    condvar: &Condvar,
    mut guard: OrderedMutexGuard<'a, LEVEL, T>,
) -> LockResult<OrderedMutexGuard<'a, LEVEL, T>> {
    #[cfg(debug_assertions)]
    {
        let raw = guard
            .inner
            .take()
            .expect("OrderedMutexGuard missing inner guard before Condvar::wait");
        match condvar.wait(raw) {
            Ok(new_guard) => {
                guard.inner = Some(new_guard);
                Ok(guard)
            }
            Err(poison) => {
                guard.inner = Some(poison.into_inner());
                Err(PoisonError::new(guard))
            }
        }
    }
    #[cfg(not(debug_assertions))]
    {
        match condvar.wait(guard.inner) {
            Ok(new_guard) => Ok(OrderedMutexGuard { inner: new_guard }),
            Err(poison) => Err(PoisonError::new(OrderedMutexGuard {
                inner: poison.into_inner(),
            })),
        }
    }
}

/// Wait with timeout on `condvar` using an [`OrderedMutexGuard`], preserving the lock-order
/// stack slot across the wait without popping or false-repushing.
pub fn wait_timeout<'a, const LEVEL: u8, T>(
    condvar: &Condvar,
    mut guard: OrderedMutexGuard<'a, LEVEL, T>,
    dur: Duration,
) -> LockResult<(OrderedMutexGuard<'a, LEVEL, T>, WaitTimeoutResult)> {
    #[cfg(debug_assertions)]
    {
        let raw = guard
            .inner
            .take()
            .expect("OrderedMutexGuard missing inner guard before Condvar::wait_timeout");
        match condvar.wait_timeout(raw, dur) {
            Ok((new_guard, result)) => {
                guard.inner = Some(new_guard);
                Ok((guard, result))
            }
            Err(poison) => {
                let (new_guard, result) = poison.into_inner();
                guard.inner = Some(new_guard);
                Err(PoisonError::new((guard, result)))
            }
        }
    }
    #[cfg(not(debug_assertions))]
    {
        match condvar.wait_timeout(guard.inner, dur) {
            Ok((new_guard, result)) => Ok((OrderedMutexGuard { inner: new_guard }, result)),
            Err(poison) => {
                let (new_guard, result) = poison.into_inner();
                Err(PoisonError::new((
                    OrderedMutexGuard { inner: new_guard },
                    result,
                )))
            }
        }
    }
}

/// RwLock tagged with a static lock-order `LEVEL` (`0..=255`, strictly ascending per thread/domain).
pub struct OrderedRwLock<const LEVEL: u8, T: ?Sized> {
    #[cfg(debug_assertions)]
    domain: u64,
    inner: RwLock<T>,
}

impl<const LEVEL: u8, T> OrderedRwLock<LEVEL, T> {
    pub const fn new(value: T) -> Self {
        Self::new_in(LockDomain::GLOBAL, value)
    }

    pub const fn new_in(domain: LockDomain, value: T) -> Self {
        #[cfg(not(debug_assertions))]
        let _ = domain;
        Self {
            #[cfg(debug_assertions)]
            domain: domain.raw_id(),
            inner: RwLock::new(value),
        }
    }

    pub fn into_inner(self) -> LockResult<T> {
        self.inner.into_inner()
    }
}

impl<const LEVEL: u8, T: ?Sized> OrderedRwLock<LEVEL, T> {
    fn domain_id(&self) -> u64 {
        #[cfg(debug_assertions)]
        {
            self.domain
        }
        #[cfg(not(debug_assertions))]
        {
            0
        }
    }

    pub fn read(&self) -> LockResult<OrderedRwLockReadGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.read() {
            Ok(guard) => Ok(OrderedRwLockReadGuard::from_inner(domain, guard)),
            Err(poison) => Err(PoisonError::new(OrderedRwLockReadGuard::from_inner(
                domain,
                poison.into_inner(),
            ))),
        }
    }

    pub fn try_read(&self) -> TryLockResult<OrderedRwLockReadGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.try_read() {
            Ok(guard) => Ok(OrderedRwLockReadGuard::from_inner(domain, guard)),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
            Err(TryLockError::Poisoned(poison)) => Err(TryLockError::Poisoned(PoisonError::new(
                OrderedRwLockReadGuard::from_inner(domain, poison.into_inner()),
            ))),
        }
    }

    pub fn write(&self) -> LockResult<OrderedRwLockWriteGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.write() {
            Ok(guard) => Ok(OrderedRwLockWriteGuard::from_inner(domain, guard)),
            Err(poison) => Err(PoisonError::new(OrderedRwLockWriteGuard::from_inner(
                domain,
                poison.into_inner(),
            ))),
        }
    }

    pub fn try_write(&self) -> TryLockResult<OrderedRwLockWriteGuard<'_, LEVEL, T>> {
        let domain = self.domain_id();
        #[cfg(debug_assertions)]
        stack::assert_ascending(domain, LEVEL);
        match self.inner.try_write() {
            Ok(guard) => Ok(OrderedRwLockWriteGuard::from_inner(domain, guard)),
            Err(TryLockError::WouldBlock) => Err(TryLockError::WouldBlock),
            Err(TryLockError::Poisoned(poison)) => Err(TryLockError::Poisoned(PoisonError::new(
                OrderedRwLockWriteGuard::from_inner(domain, poison.into_inner()),
            ))),
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    pub fn get_mut(&mut self) -> LockResult<&mut T> {
        self.inner.get_mut()
    }
}

impl<const LEVEL: u8, T: Default> Default for OrderedRwLock<LEVEL, T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<const LEVEL: u8, T> From<T> for OrderedRwLock<LEVEL, T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<const LEVEL: u8, T: ?Sized + fmt::Debug> fmt::Debug for OrderedRwLock<LEVEL, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrderedRwLock")
            .field("level", &LEVEL)
            .field("inner", &&self.inner)
            .finish()
    }
}

/// Shared read RAII guard for [`OrderedRwLock`].
pub struct OrderedRwLockReadGuard<'a, const LEVEL: u8, T: ?Sized + 'a> {
    #[cfg(debug_assertions)]
    domain: u64,
    inner: RwLockReadGuard<'a, T>,
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> OrderedRwLockReadGuard<'a, LEVEL, T> {
    fn from_inner(_domain: u64, guard: RwLockReadGuard<'a, T>) -> Self {
        #[cfg(debug_assertions)]
        stack::push(_domain, LEVEL);
        Self {
            #[cfg(debug_assertions)]
            domain: _domain,
            inner: guard,
        }
    }
}

#[cfg(debug_assertions)]
impl<'a, const LEVEL: u8, T: ?Sized + 'a> Drop for OrderedRwLockReadGuard<'a, LEVEL, T> {
    fn drop(&mut self) {
        stack::pop(self.domain, LEVEL);
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> Deref for OrderedRwLockReadGuard<'a, LEVEL, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Debug + 'a> fmt::Debug
    for OrderedRwLockReadGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Display + 'a> fmt::Display
    for OrderedRwLockReadGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}

/// Exclusive write RAII guard for [`OrderedRwLock`].
pub struct OrderedRwLockWriteGuard<'a, const LEVEL: u8, T: ?Sized + 'a> {
    #[cfg(debug_assertions)]
    domain: u64,
    inner: RwLockWriteGuard<'a, T>,
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> OrderedRwLockWriteGuard<'a, LEVEL, T> {
    fn from_inner(_domain: u64, guard: RwLockWriteGuard<'a, T>) -> Self {
        #[cfg(debug_assertions)]
        stack::push(_domain, LEVEL);
        Self {
            #[cfg(debug_assertions)]
            domain: _domain,
            inner: guard,
        }
    }
}

#[cfg(debug_assertions)]
impl<'a, const LEVEL: u8, T: ?Sized + 'a> Drop for OrderedRwLockWriteGuard<'a, LEVEL, T> {
    fn drop(&mut self) {
        stack::pop(self.domain, LEVEL);
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> Deref for OrderedRwLockWriteGuard<'a, LEVEL, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + 'a> DerefMut for OrderedRwLockWriteGuard<'a, LEVEL, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Debug + 'a> fmt::Debug
    for OrderedRwLockWriteGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&**self, f)
    }
}

impl<'a, const LEVEL: u8, T: ?Sized + fmt::Display + 'a> fmt::Display
    for OrderedRwLockWriteGuard<'a, LEVEL, T>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&**self, f)
    }
}

#[cfg(test)]
mod tests {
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
}
