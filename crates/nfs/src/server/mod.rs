//! Bounded TCP workers and export policy. AUTH_SYS is for explicitly trusted peers.
mod batch;
mod compound;
mod config;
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

#[derive(Default)]
struct Admission {
    paused: bool,
    active: usize,
}
struct Shared {
    fs: Arc<dyn FileSystem>,
    config: Config,
    state: Mutex<State>,
    stop: AtomicBool,
    active: AtomicUsize,
    next_connection: AtomicU64,
    connections: Mutex<BTreeMap<u64, TcpStream>>,
    replays: replay::Cache,
    stable_writes: stable_write::Inodes,
    admission: Mutex<Admission>,
    quiescent: Condvar,
    administration: Mutex<()>,
    pairs: pair::Counters,
    batches: batch::Counters,
    reader: Mutex<Option<reads::Lane>>,
}
struct Request<'a>(&'a Shared);
impl Shared {
    fn enter(&self) -> io::Result<Option<Request<'_>>> {
        let mut admission = self
            .admission
            .lock()
            .map_err(|_| io::Error::other("NFS admission poisoned"))?;
        if admission.paused {
            return Ok(None);
        }
        admission.active += 1;
        Ok(Some(Request(self)))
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
        let mut admission = self.0.admission.lock().unwrap_or_else(|e| e.into_inner());
        admission.active -= 1;
        // Freeze waits only for the last admitted compound after pausing, under this mutex.
        if admission.paused && admission.active == 0 {
            self.0.quiescent.notify_all();
        }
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
        Ok(Self {
            listener,
            shared: Arc::new(Shared {
                fs: filesystem,
                config,
                state: Mutex::new(state),
                stop: AtomicBool::new(false),
                active: AtomicUsize::new(0),
                next_connection: AtomicU64::new(1),
                connections: Mutex::new(BTreeMap::new()),
                replays,
                stable_writes: stable_write::Inodes::default(),
                admission: Mutex::new(Admission::default()),
                quiescent: Condvar::new(),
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
                    && state.ensure_serving().is_ok()
                {
                    let _ = state.expire_if_due(self.shared.fs.as_ref());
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
                    // Dedicated nonblocking OS-thread NFS accept loop backoff.
                    #[allow(clippy::disallowed_methods)]
                    thread::sleep(Duration::from_millis(10))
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
        let mut gate = self
            .shared
            .admission
            .lock()
            .map_err(|_| io::Error::other("NFS admission poisoned"))?;
        gate.paused = true;
        while gate.active != 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "NFS commands did not drain",
                ));
            }
            let (next, wait) = self
                .shared
                .quiescent
                .wait_timeout(gate, remaining)
                .map_err(|_| io::Error::other("NFS admission poisoned"))?;
            gate = next;
            if wait.timed_out() && gate.active != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "NFS commands did not drain",
                ));
            }
        }
        drop(gate);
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
        self.shared
            .admission
            .lock()
            .map_err(|_| io::Error::other("NFS admission poisoned"))?
            .paused = false;
        Ok(())
    }
    pub fn is_paused(&self) -> bool {
        self.shared
            .admission
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .paused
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
