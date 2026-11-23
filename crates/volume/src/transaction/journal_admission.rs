//! Node-wide journal slots independent of any Store's write and recovery state.
mod trace;
use super::{
    Admission, Kind, Permit, Store, fenced, lock_error,
    queue::{CommitQueue, CommitQueueStats},
};
use crate::{
    Error, Result,
    budget::{Class as BudgetClass, MemoryLease},
};
use std::{
    mem::size_of,
    sync::{Arc, Condvar, Mutex, MutexGuard},
    time::{Duration, Instant},
};

const SLOTS: usize = 2;

/// One node-wide limit shared by separate local owners. Its budget lease owns no Store.
pub struct NodeJournalAdmission {
    state: Mutex<State>,
    changed: Condvar,
    max_waiters: usize,
    timeout: Duration,
}

enum Fairness {
    Immediate { _memory: MemoryLease },
    Queued(CommitQueue),
}

struct State {
    appends: usize,
    intakes: usize,
    waiters: usize,
    fairness: Fairness,
    history: Option<Box<trace::History>>,
}

impl State {
    fn queue(&mut self) -> Option<&mut CommitQueue> {
        match &mut self.fairness {
            Fairness::Immediate { .. } => None,
            Fairness::Queued(queue) => Some(queue),
        }
    }
}

impl NodeJournalAdmission {
    fn admit(self: &Arc<Self>, store: &Store, kind: Kind) -> Result<NodeJournalPermit> {
        let class = model::io::current();
        let mut state = self.state.lock().map_err(|_| lock_error())?;
        let mut traced_slot = None;
        let mut capture = None;
        if matches!(kind, Kind::Intake) {
            if state.intakes == SLOTS {
                return Err(Error::ResourceExhausted(
                    "node shard intake limit reached".into(),
                ));
            }
            state.intakes += 1;
        } else {
            if state.appends < SLOTS && state.waiters == 0 {
                if let Some(queue) = state.queue() {
                    queue.start(class);
                }
            } else {
                let waiting = state.waiters;
                let queue = state
                    .queue()
                    .ok_or_else(|| Error::ResourceExhausted("shard append limit reached".into()))?;
                let waiter = store.register_journal_waiter()?;
                let ticket = queue.push(
                    class,
                    waiting,
                    self.max_waiters,
                    "journal append waiter limit reached",
                )?;
                state.waiters += 1;
                let initial = state.history.as_ref().map(|history| history.snapshot());
                let start = Instant::now();
                let deadline = start + self.timeout;
                let mut expired = false;
                let result = loop {
                    // Only the requesting owner can cancel its wait.
                    if let Err(error) = store.journal_state() {
                        break Err(error);
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        expired = true;
                        break Err(Error::ResourceExhausted(
                            "journal append wait timed out".into(),
                        ));
                    }
                    if state.appends < SLOTS && state.queue().unwrap().is_next(ticket) {
                        break Ok(());
                    }
                    state = self
                        .changed
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(|error| error.into_inner())
                        .0;
                };
                state.waiters -= 1;
                let waited = start.elapsed();
                if let Some(initial) = initial
                    && (expired || waited >= Duration::from_millis(2))
                {
                    let eligible = state.appends < SLOTS && state.queue().unwrap().is_next(ticket);
                    capture = state
                        .history
                        .as_mut()
                        .unwrap()
                        .capture(initial, expired)
                        .map(|capture| capture.for_waiter(class, waited, eligible, result.is_ok()));
                }
                state
                    .queue()
                    .unwrap()
                    .finish(ticket, waited, result.is_ok());
                drop(waiter);
                self.changed.notify_all();
                if model::io::trace::enabled()
                    && let Some(trace) = model::io::trace::current()
                {
                    trace.elapsed(model::io::trace::Stage::JournalQueue, waited);
                }
                if let Err(error) = result {
                    drop(state);
                    if let Some(capture) = capture {
                        capture.emit();
                    }
                    return Err(error);
                }
            }
            state.appends += 1;
            traced_slot = state
                .history
                .as_mut()
                .map(|history| history.start(class, capture));
        }
        Ok(NodeJournalPermit {
            node: self.clone(),
            kind,
            traced_slot,
        })
    }

    pub(super) fn notify_waiters(&self) {
        let _state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        self.changed.notify_all();
    }

    fn stats(&self) -> CommitQueueStats {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let waiting = state.waiters;
        state
            .queue()
            .map_or_else(CommitQueueStats::default, |queue| queue.snapshot(waiting))
    }
}

pub(super) struct NodeJournalPermit {
    node: Arc<NodeJournalAdmission>,
    kind: Kind,
    traced_slot: Option<u8>,
}

impl Drop for NodeJournalPermit {
    fn drop(&mut self) {
        let mut state = self
            .node
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if matches!(self.kind, Kind::Intake) {
            state.intakes -= 1;
        } else {
            let capture = self
                .traced_slot
                .and_then(|slot| state.history.as_mut().unwrap().release(slot));
            state.appends -= 1;
            self.node.changed.notify_all();
            drop(state);
            if let Some(capture) = capture {
                capture.emit();
            }
        }
    }
}

struct LocalWaiter<'a> {
    store: &'a Store,
    _memory: MemoryLease,
}

impl Drop for LocalWaiter<'_> {
    fn drop(&mut self) {
        let mut admission = self
            .store
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        admission.journal_waiters -= 1;
        if admission.is_closed() {
            self.store.inner.changed.notify_all();
        }
    }
}

impl Store {
    /// Reserve the fixed coordinator storage from this owner's budget. Zero timeout disables waits.
    pub fn create_node_journal_admission(
        &self,
        max_waiters: usize,
        timeout: Duration,
    ) -> Result<Arc<NodeJournalAdmission>> {
        if max_waiters > 1024 || timeout > Duration::from_secs(2) {
            return Err(Error::InvalidArgument(
                "invalid node journal admission limits",
            ));
        }
        let tracing = model::io::trace::enabled();
        let history_bytes = if tracing {
            size_of::<trace::History>()
        } else {
            0
        };
        let memory = self.reserve_memory(
            size_of::<NodeJournalAdmission>() + 2 * size_of::<usize>() + history_bytes,
        )?;
        let fairness = if timeout.is_zero() {
            Fairness::Immediate { _memory: memory }
        } else {
            Fairness::Queued(CommitQueue::new(memory))
        };
        Ok(Arc::new(NodeJournalAdmission {
            state: Mutex::new(State {
                appends: 0,
                intakes: 0,
                waiters: 0,
                fairness,
                history: tracing.then(|| Box::new(trace::History::default())),
            }),
            changed: Condvar::new(),
            max_waiters,
            timeout,
        }))
    }

    /// Bind before serving this owner.
    pub fn attach_node_journal_admission(&self, node: Arc<NodeJournalAdmission>) -> Result<()> {
        let state = self.journal_state()?;
        if state.journal_appends != 0 || state.journal_intakes != 0 || state.journal_waiters != 0 {
            return Err(Error::Conflict("journal admission already in use".into()));
        }
        self.inner
            .node_journal_admission
            .set(node)
            .map_err(|_| Error::Conflict("journal admission is already configured".into()))
    }

    /// Limit journal actors in a partitioned node without growing the two-slot envelope.
    pub fn limit_journal_slots(&self, appends: usize, intakes: usize) -> Result<()> {
        if !(1..=SLOTS).contains(&appends) || intakes > SLOTS {
            return Err(Error::InvalidArgument("invalid journal slot limits"));
        }
        let mut state = self.journal_state()?;
        if state.journal_appends != 0
            || state.journal_intakes != 0
            || state.journal_waiters != 0
            || state.journal_slots.is_some()
        {
            return Err(Error::Conflict("journal slot limits already in use".into()));
        }
        state.journal_slots = Some((appends, intakes));
        Ok(())
    }

    pub(crate) fn admit_journal(&self, kind: Kind) -> Result<Permit> {
        let mut local = self.journal_state()?;
        let Some(node) = self.inner.node_journal_admission.get() else {
            local.reserve_journal(kind)?;
            return Ok(Permit::new(self.inner.clone(), kind));
        };
        // A stricter owner-local cap still rejects independently of the node queue.
        if matches!(kind, Kind::Intake) || local.journal_slots.is_some_and(|slots| slots.0 < SLOTS)
        {
            local.check_journal_capacity(kind)?;
        }
        drop(local);

        let shared = node.admit(self, kind)?;
        self.journal_state()?.reserve_journal(kind)?;
        let mut permit = Permit::new(self.inner.clone(), kind);
        permit.shared = Some(shared);
        Ok(permit)
    }

    /// Wait for local append capacity without taking a permit. A configured node
    /// queue still owns cross-Pool admission, including any configured wait.
    pub fn wait_for_local_journal_capacity(&self, timeout: Duration) -> Result<Option<bool>> {
        if timeout.is_zero() || self.inner.node_journal_admission.get().is_some() {
            return Ok(None);
        }
        let start = Instant::now();
        let state = self.journal_state()?;
        if state.check_journal_capacity(Kind::Journal).is_ok() {
            return Ok(Some(true));
        }
        let mut state = state;
        let waiter = self.register_journal_waiter_in(&mut state)?;
        let result = (|| {
            // Keep this guard inside the closure so the waiter can safely release
            // its registration on success, timeout or drain.
            let mut state = state;
            loop {
                self.check_journal_state(&state)?;
                if state.check_journal_capacity(Kind::Journal).is_ok() {
                    return Ok(Some(true));
                }
                let remaining = timeout.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Ok(Some(false));
                }
                state = self
                    .inner
                    .changed
                    .wait_timeout(state, remaining)
                    .map_err(|_| lock_error())?
                    .0;
            }
        })();
        drop(waiter);
        if let Some(trace) = model::io::trace::current() {
            trace.elapsed(model::io::trace::Stage::JournalQueue, start.elapsed());
        }
        result
    }

    fn check_journal_state(&self, state: &Admission) -> Result<()> {
        if self.is_fenced() {
            return Err(fenced());
        }
        if state.is_closed() {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        Ok(())
    }

    fn journal_state(&self) -> Result<MutexGuard<'_, Admission>> {
        let state = self.inner.admission.lock().map_err(|_| lock_error())?;
        self.check_journal_state(&state)?;
        Ok(state)
    }

    fn register_journal_waiter(&self) -> Result<LocalWaiter<'_>> {
        let mut state = self.journal_state()?;
        self.register_journal_waiter_in(&mut state)
    }

    fn register_journal_waiter_in(&self, state: &mut Admission) -> Result<LocalWaiter<'_>> {
        if state.journal_waiters
            >= self
                .limits()
                .max_write_waiters
                .saturating_sub(state.waiters)
        {
            return Err(Error::ResourceExhausted(
                "journal append waiter limit reached".into(),
            ));
        }
        let memory = self.inner.budget.reserve(1024, BudgetClass::General)?;
        state.journal_waiters += 1;
        Ok(LocalWaiter {
            store: self,
            _memory: memory,
        })
    }

    pub fn journal_queue_stats(&self) -> CommitQueueStats {
        self.inner
            .node_journal_admission
            .get()
            .map_or_else(CommitQueueStats::default, |node| node.stats())
    }
}

impl Admission {
    fn check_journal_capacity(&self, kind: Kind) -> Result<()> {
        let (appends, intakes) = self.journal_slots.unwrap_or((SLOTS, SLOTS));
        if matches!(kind, Kind::Intake) {
            if self.journal_intakes >= intakes {
                return Err(Error::ResourceExhausted(
                    "shard intake limit reached".into(),
                ));
            }
        } else if self.journal_appends >= appends {
            return Err(Error::ResourceExhausted(
                "shard append limit reached".into(),
            ));
        }
        Ok(())
    }

    fn reserve_journal(&mut self, kind: Kind) -> Result<()> {
        self.check_journal_capacity(kind)?;
        if matches!(kind, Kind::Intake) {
            self.journal_intakes += 1;
        } else {
            self.journal_appends += 1;
        }
        Ok(())
    }
}
