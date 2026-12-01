//! Bounded TCP workers and export policy. AUTH_SYS is for explicitly trusted peers.
mod batch;
mod compound;
mod config;
mod metadata_fast;
mod stable_write;
mod state_io;
mod worker;
pub use batch::BatchStats;
#[cfg(test)]
pub(crate) use compound::run as test_compound;
pub use config::Config;
#[cfg(test)]
use worker::{connection, process};
use worker::{send_pair, send_record};
mod operations;
mod pair;
mod reads;
mod replay;
pub use pair::PairStats;

use crate::{filesystem::FileSystem, replay_log::ReplayLog, state::State};
use model::MutexExt;
pub(super) use model::io::trace::{self as request_trace, Operation, Stage, Trace};
use std::{
    collections::BTreeMap,
    io,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);

#[derive(Default)]
struct StopWaiter {
    stopped: Mutex<bool>,
    notify: Condvar,
}

impl StopWaiter {
    fn signal(&self) {
        let mut stopped = self.stopped.lock_or_recover();
        *stopped = true;
        self.notify.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) {
        let stopped = self.stopped.lock_or_recover();
        if *stopped {
            return;
        }
        let _ = self.notify.wait_timeout(stopped, timeout);
    }
}

#[derive(Default)]
struct Admission {
    paused: AtomicBool,
    active: AtomicUsize,
    quiesce: Mutex<()>,
    quiescent: Condvar,
}

impl Admission {
    fn enter(&self) -> bool {
        if self.paused.load(Ordering::Acquire) {
            return false;
        }
        // SeqCst pairs with freeze()'s store(paused=true) + load(active) to prevent StoreLoad reordering.
        self.active.fetch_add(1, Ordering::SeqCst);
        if self.paused.load(Ordering::SeqCst) {
            self.leave();
            return false;
        }
        true
    }

    fn leave(&self) {
        // SeqCst ensures freeze() either sees active == 0 or we observe paused == true.
        let previous = self.active.fetch_sub(1, Ordering::SeqCst);
        if previous == 1 && self.paused.load(Ordering::SeqCst) {
            let _guard = self.quiesce.lock_or_recover();
            self.quiescent.notify_all();
        }
    }

    fn freeze(&self, deadline: Instant) -> io::Result<()> {
        let mut guard = self
            .quiesce
            .lock()
            .map_err(|_| io::Error::other("NFS admission poisoned"))?;
        self.paused.store(true, Ordering::SeqCst);
        while self.active.load(Ordering::SeqCst) != 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "NFS commands did not drain",
                ));
            }
            let (next, wait) = self
                .quiescent
                .wait_timeout(guard, remaining)
                .map_err(|_| io::Error::other("NFS admission poisoned"))?;
            guard = next;
            if wait.timed_out() && self.active.load(Ordering::SeqCst) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "NFS commands did not drain",
                ));
            }
        }
        Ok(())
    }

    fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
    }

    fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn lock(&self) -> io::Result<AdmissionGuard<'_>> {
        let paused = self.paused.load(Ordering::SeqCst);
        Ok(AdmissionGuard {
            admission: self,
            initial_paused: paused,
            paused,
            active: self.active.load(Ordering::SeqCst),
        })
    }
}

#[cfg(test)]
struct AdmissionGuard<'a> {
    admission: &'a Admission,
    initial_paused: bool,
    pub(super) paused: bool,
    pub(super) active: usize,
}

#[cfg(test)]
impl Drop for AdmissionGuard<'_> {
    fn drop(&mut self) {
        if self.paused != self.initial_paused {
            self.admission.paused.store(self.paused, Ordering::SeqCst);
        }
    }
}

struct Shared {
    fs: Arc<dyn FileSystem>,
    config: Config,
    handle_secret: [u8; 32],
    grace_cleared: AtomicBool,
    fenced: AtomicBool,
    state: Mutex<State>,
    stop: AtomicBool,
    stop_waiter: StopWaiter,
    active: AtomicUsize,
    next_connection: AtomicU64,
    connections: Mutex<BTreeMap<u64, TcpStream>>,
    replays: replay::Cache,
    stable_writes: stable_write::Inodes,
    admission: Admission,
    administration: Mutex<()>,
    pairs: pair::Counters,
    batches: batch::Counters,
    reader: Mutex<Option<reads::Lane>>,
}
struct Request<'a>(&'a Shared);
impl Shared {
    fn enter(&self) -> io::Result<Option<Request<'_>>> {
        Ok(self.admission.enter().then(|| Request(self)))
    }

    fn sync_state_flags(&self, state: &State) {
        if state.ensure_serving().is_err() {
            self.fenced.store(true, Ordering::Release);
        }
        if !state.grace() && !self.grace_cleared.load(Ordering::Relaxed) {
            self.grace_cleared.store(true, Ordering::Release);
        }
    }

    fn extra_record_credits(&self, count: usize) -> Option<Option<contracts::admission::Credit>> {
        let (available, credit) = self.reserve_record_window(count);
        (available == count).then_some(credit)
    }

    fn reserve_record_window(&self, count: usize) -> (usize, Option<contracts::admission::Credit>) {
        match &self.config.node_credits {
            Some(node) => node
                .reserve_available(
                    model::io::Class::Nfs,
                    count,
                    self.config.max_record_bytes + self.config.max_reply_bytes + 4,
                )
                .map_or((0, None), |(count, credit)| (count, Some(credit))),
            None => (count, None),
        }
    }
}
impl Drop for Request<'_> {
    fn drop(&mut self) {
        self.0.admission.leave();
    }
}
impl Drop for Shared {
    fn drop(&mut self) {
        if let Ok(state) = self.state.get_mut() {
            for open in state.opens.values() {
                let _ = self.fs.close(open.inode);
            }
        }
    }
}

pub struct Server {
    listener: TcpListener,
    shared: Arc<Shared>,
}
pub struct RunningServer {
    address: SocketAddr,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Server {
    pub fn bind(
        address: impl ToSocketAddrs,
        filesystem: Arc<dyn FileSystem>,
        config: Config,
    ) -> io::Result<Self> {
        Self::bind_inner(address, filesystem, config, None)
    }
    pub fn bind_handoff(
        address: impl ToSocketAddrs,
        filesystem: Arc<dyn FileSystem>,
        config: Config,
        token: crate::HandoffToken,
    ) -> io::Result<Self> {
        Self::bind_inner(address, filesystem, config, Some(token))
    }
    pub fn import_handoff(
        config: &Config,
        token: &crate::HandoffToken,
        bytes: &[u8],
    ) -> io::Result<()> {
        config.validate()?;
        let persistence = persistence(config, token.export)?;
        State::import(persistence, token.export, config, token, bytes).map_err(io::Error::other)
    }
    fn bind_inner(
        address: impl ToSocketAddrs,
        filesystem: Arc<dyn FileSystem>,
        config: Config,
        token: Option<crate::HandoffToken>,
    ) -> io::Result<Self> {
        config.validate()?;
        filesystem
            .getattr(filesystem.root())
            .map_err(io::Error::other)?;
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let (state, replays) = if let Some(token) = token {
            State::restore(
                persistence(&config, filesystem.export_id())?,
                filesystem.as_ref(),
                &config,
                &token,
            )
            .map_err(io::Error::other)?
        } else {
            let state = if let Some(store) = &config.state_store {
                State::load_store(
                    store.clone(),
                    filesystem.export_id(),
                    config.max_clients,
                    config.max_states,
                    config.lease,
                )
            } else {
                State::load(
                    &config.state_directory,
                    filesystem.export_id(),
                    config.max_clients,
                    config.max_states,
                    config.lease,
                )
            }
            .map_err(io::Error::other)?;
            (state, ReplayLog::new(config.max_replay_bytes))
        };
        let replays = replay::Cache::new(replays);
        let handle_secret = state.secret;
        let grace_cleared = AtomicBool::new(!state.grace());
        Ok(Self {
            listener,
            shared: Arc::new(Shared {
                fs: filesystem,
                config,
                handle_secret,
                grace_cleared,
                fenced: AtomicBool::new(false),
                state: Mutex::new(state),
                stop: AtomicBool::new(false),
                stop_waiter: StopWaiter::default(),
                active: AtomicUsize::new(0),
                next_connection: AtomicU64::new(1),
                connections: Mutex::new(BTreeMap::new()),
                replays,
                stable_writes: stable_write::Inodes::default(),
                admission: Admission::default(),
                administration: Mutex::new(()),
                pairs: pair::Counters::default(),
                batches: batch::Counters::default(),
                reader: Mutex::new(None),
            }),
        })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub fn start(self) -> io::Result<RunningServer> {
        let address = self.local_addr()?;
        let shared = self.shared.clone();
        let thread = thread::Builder::new()
            .name("nfs-accept".into())
            .stack_size(512 * 1024)
            .spawn(move || self.serve())?;
        Ok(RunningServer {
            address,
            shared,
            thread: Some(thread),
        })
    }
    fn serve(self) -> io::Result<()> {
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let mut maintenance = Instant::now();
        while !self.shared.stop.load(Ordering::Acquire) {
            if maintenance.elapsed() >= Duration::from_secs(1) {
                if let Some(_request) = self.shared.enter()?
                    && let Ok(mut state) = self.shared.state.try_lock()
                {
                    self.shared.sync_state_flags(&state);
                    if state.ensure_serving().is_ok() {
                        let _ = state.expire_if_due(self.shared.fs.as_ref());
                        self.shared.sync_state_flags(&state);
                    }
                }
                maintenance = Instant::now();
            }
            match self.listener.accept() {
                Ok((stream, peer)) => {
                    if !self.shared.config.allows_peer(peer.ip())
                        || self.shared.active.load(Ordering::Acquire)
                            >= self.shared.config.max_connections
                    {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                    // Accepted sockets inherit nonblocking mode on some platforms.
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(self.shared.config.connection_timeout))?;
                    stream.set_write_timeout(Some(self.shared.config.connection_timeout))?;
                    stream.set_nodelay(true)?;
                    let id = self.shared.next_connection.fetch_add(1, Ordering::Relaxed);
                    self.shared
                        .connections
                        .lock()
                        .map_err(|_| io::Error::other("NFS lock poisoned"))?
                        .insert(id, stream.try_clone()?);
                    self.shared.active.fetch_add(1, Ordering::AcqRel);
                    let shared = self.shared.clone();
                    match thread::Builder::new()
                        .name("nfs-client".into())
                        .stack_size(512 * 1024)
                        .spawn(move || {
                            let _ = model::io::with_class(model::io::Class::Nfs, || {
                                worker::connection(stream, peer, &shared)
                            });
                            if let Ok(mut connections) = shared.connections.lock() {
                                connections.remove(&id);
                            }
                            shared.active.fetch_sub(1, Ordering::AcqRel);
                        }) {
                        Ok(worker) => workers.push(worker),
                        Err(error) => {
                            self.shared.active.fetch_sub(1, Ordering::AcqRel);
                            self.shared
                                .connections
                                .lock()
                                .map_err(|_| io::Error::other("NFS lock poisoned"))?
                                .remove(&id);
                            return Err(error);
                        }
                    }
                    workers.retain(|worker| !worker.is_finished());
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.shared.stop_waiter.wait_timeout(ACCEPT_BACKOFF);
                }
                Err(error) => return Err(error),
            }
        }
        for worker in workers {
            let _ = worker.join();
        }
        Ok(())
    }
}
impl RunningServer {
    pub fn batch_stats(&self) -> BatchStats {
        self.shared.batches.snapshot()
    }
    /// Constant-space counters; these are not persisted or reset during measurement.
    pub fn pair_stats(&self) -> PairStats {
        self.shared.pairs.snapshot()
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    /// Pause admission and maintenance, wait for current commands, and persist full state.
    /// Timeout/failure deliberately leaves admission paused until explicit resume or shutdown.
    pub fn freeze(&self, timeout: Duration) -> io::Result<crate::HandoffToken> {
        let _administration = self
            .shared
            .administration
            .lock()
            .map_err(|_| io::Error::other("NFS administration poisoned"))?;
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "handoff timeout overflow")
        })?;
        self.shared.admission.freeze(deadline)?;
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("NFS state poisoned"))?;
        self.shared.replays.snapshot(|replays| {
            state
                .freeze_snapshot(replays, &self.shared.config)
                .map_err(io::Error::other)
        })
    }
    pub fn export_handoff(&self, token: &crate::HandoffToken) -> io::Result<contracts::StateValue> {
        let state = self
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("NFS state poisoned"))?;
        state.export_snapshot(token).map_err(io::Error::other)
    }
    pub fn resume(&self) -> io::Result<()> {
        let _administration = self
            .shared
            .administration
            .lock()
            .map_err(|_| io::Error::other("NFS administration poisoned"))?;
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("NFS state poisoned"))?;
        state.cancel_handoff().map_err(io::Error::other)?;
        self.shared.admission.resume();
        Ok(())
    }
    pub fn is_paused(&self) -> bool {
        self.shared.admission.is_paused()
    }
    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop();
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| io::Error::other("NFS accept worker panicked"))?
        } else {
            Ok(())
        }
    }
    fn stop(&self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.stop_waiter.signal();
        if let Ok(connections) = self.shared.connections.lock() {
            for stream in connections.values() {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}
impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn persistence(
    config: &Config,
    export: [u8; 16],
) -> io::Result<crate::state::persistence::Persistence> {
    if let Some(store) = &config.state_store {
        Ok(crate::state::persistence::Persistence::native(
            store.clone(),
            export,
        ))
    } else {
        crate::state::persistence::Persistence::files(&config.state_directory)
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::pair::tests::Fixture;
    use std::{
        sync::{Arc, Barrier, mpsc},
        thread,
        time::Duration,
    };

    #[test]
    fn atomic_admission_freeze_drains_inflight_and_blocks_entrants_until_resume() {
        let fixture = Fixture::new(true);
        let running = fixture.server.start().unwrap();
        let shared = running.shared.clone();

        let entered = Arc::new(Barrier::new(5));
        let release = Arc::new(Barrier::new(5));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let shared = shared.clone();
            let entered = entered.clone();
            let release = release.clone();
            workers.push(thread::spawn(move || {
                let request = shared.enter().unwrap().unwrap();
                entered.wait();
                release.wait();
                drop(request);
            }));
        }
        entered.wait();
        assert_eq!(shared.admission.lock().unwrap().active, 4);

        let err = running.freeze(Duration::from_millis(15)).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(running.is_paused());
        assert!(shared.enter().unwrap().is_none());
        assert_eq!(shared.admission.lock().unwrap().active, 4);

        let (tx, rx) = mpsc::channel();
        let freezer = thread::spawn({
            let shared = shared.clone();
            move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                tx.send(shared.admission.freeze(deadline)).unwrap();
            }
        });
        release.wait();
        for worker in workers {
            worker.join().unwrap();
        }
        rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
        freezer.join().unwrap();
        assert_eq!(shared.admission.lock().unwrap().active, 0);
        assert!(shared.enter().unwrap().is_none());

        let token = running.freeze(Duration::from_secs(2)).unwrap();
        assert!(running.export_handoff(&token).is_ok());
        running.resume().unwrap();
        assert!(!running.is_paused());
        let admitted = shared.enter().unwrap();
        assert!(admitted.is_some());
        drop(admitted);
        running.shutdown().unwrap();
    }

    #[test]
    fn stop_waiter_wakes_immediately_on_shutdown_signal() {
        let waiter = Arc::new(super::StopWaiter::default());
        let entered = Arc::new(Barrier::new(2));
        let start = std::time::Instant::now();
        let handle = {
            let waiter = waiter.clone();
            let entered = entered.clone();
            thread::spawn(move || {
                entered.wait();
                waiter.wait_timeout(Duration::from_secs(2));
            })
        };
        entered.wait();
        waiter.signal();
        handle.join().unwrap();
        assert!(start.elapsed() < Duration::from_millis(250));
    }
}
