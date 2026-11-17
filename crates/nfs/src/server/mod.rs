//! Bounded TCP workers and export policy. AUTH_SYS is for explicitly trusted peers.
mod batch;
mod compound;
mod state_io;
pub use batch::BatchStats;
#[cfg(test)]
pub(crate) use compound::run as test_compound;
mod operations;
mod pair;
mod replay;
pub use pair::PairStats;

use crate::{filesystem::FileSystem, rpc, state::State, wire::*};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Config {
    pub state_directory: PathBuf,
    pub state_store: Option<Arc<dyn contracts::StateStore>>,
    /// AUTH_SYS has no cryptographic authentication; only these exact peer IPs are exported.
    pub allowed_peers: Vec<IpAddr>,
    pub root_squash: bool,
    pub read_only: bool,
    pub max_connections: usize,
    pub max_record_bytes: usize,
    pub max_reply_bytes: usize,
    pub max_io_bytes: u32,
    pub max_clients: usize,
    pub max_states: usize,
    pub max_replay_bytes: usize,
    pub lease: Duration,
    pub connection_timeout: Duration,
}
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("state_directory", &self.state_directory)
            .field(
                "state_store",
                &self.state_store.as_ref().map(|_| "configured"),
            )
            .field("allowed_peers", &self.allowed_peers)
            .field("root_squash", &self.root_squash)
            .field("read_only", &self.read_only)
            .field("max_connections", &self.max_connections)
            .field("max_record_bytes", &self.max_record_bytes)
            .field("max_reply_bytes", &self.max_reply_bytes)
            .field("max_io_bytes", &self.max_io_bytes)
            .field("max_clients", &self.max_clients)
            .field("max_states", &self.max_states)
            .field("max_replay_bytes", &self.max_replay_bytes)
            .field("lease", &self.lease)
            .field("connection_timeout", &self.connection_timeout)
            .finish()
    }
}
impl Config {
    pub fn new(state_directory: impl Into<PathBuf>) -> Self {
        Self {
            state_directory: state_directory.into(),
            state_store: None,
            allowed_peers: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ],
            root_squash: true,
            read_only: false,
            max_connections: 16,
            max_record_bytes: 1024 * 1024,
            max_reply_bytes: 1024 * 1024,
            max_io_bytes: 64 * 1024,
            max_clients: 128,
            max_states: 1024,
            max_replay_bytes: 4 * 1024 * 1024,
            lease: Duration::from_secs(90),
            connection_timeout: Duration::from_secs(30),
        }
    }
    pub fn with_state_store(store: Arc<dyn contracts::StateStore>) -> Self {
        let mut config = Self::new(PathBuf::new());
        config.state_store = Some(store);
        config
    }
    pub(crate) fn policy_digest(&self) -> [u8; 32] {
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja-nfs-handoff-policy-v1");
        hash.update(&[u8::from(self.root_squash), u8::from(self.read_only)]);
        hash.update(&(self.lease.as_nanos() as u64).to_be_bytes());
        for value in [
            self.max_record_bytes as u64,
            self.max_reply_bytes as u64,
            self.max_io_bytes as u64,
        ] {
            hash.update(&value.to_be_bytes());
        }
        let mut peers = self.allowed_peers.clone();
        peers.sort_unstable();
        peers.dedup();
        for peer in peers {
            match peer {
                IpAddr::V4(ip) => {
                    hash.update(&[4]);
                    hash.update(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    hash.update(&[6]);
                    hash.update(&ip.octets());
                }
            }
        }
        *hash.finalize().as_bytes()
    }
    fn validate(&self) -> io::Result<()> {
        if self.allowed_peers.is_empty()
            || self.allowed_peers.len() > 256
            || self.max_connections == 0
            || self.max_connections > 128
            || self.max_record_bytes < 4096
            || self.max_record_bytes > 4 * 1024 * 1024
            || self.max_reply_bytes < 4096
            || self.max_reply_bytes > 4 * 1024 * 1024
            || self.max_io_bytes == 0
            || self.max_io_bytes as usize + 1024 > self.max_record_bytes
            || self.max_io_bytes as usize + 1024 > self.max_reply_bytes
            || self.max_replay_bytes > 64 * 1024 * 1024
            || self.connection_timeout.is_zero()
            || self.lease.as_secs() == 0
            || self.lease.as_secs() > u32::MAX as u64
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid NFS resource configuration",
            ));
        }
        Ok(())
    }
}

pub(crate) struct Replay {
    pub(crate) peer: IpAddr,
    pub(crate) digest: [u8; 32],
    pub(crate) response: Vec<u8>,
}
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
    replays: Mutex<VecDeque<Replay>>,
    admission: Mutex<Admission>,
    quiescent: Condvar,
    administration: Mutex<()>,
    pairs: pair::Counters,
    batches: batch::Counters,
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
            (state, VecDeque::new())
        };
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
                replays: Mutex::new(replays),
                admission: Mutex::new(Admission::default()),
                quiescent: Condvar::new(),
                administration: Mutex::new(()),
                pairs: pair::Counters::default(),
                batches: batch::Counters::default(),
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
                    if !self.shared.config.allowed_peers.contains(&peer.ip())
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
                            let _ = connection(stream, peer, &shared);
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
        let replays = self
            .shared
            .replays
            .lock()
            .map_err(|_| io::Error::other("NFS replay cache poisoned"))?;
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("NFS state poisoned"))?;
        state
            .freeze_snapshot(&replays, &self.shared.config)
            .map_err(io::Error::other)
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

fn connection(mut stream: TcpStream, peer: SocketAddr, shared: &Shared) -> io::Result<()> {
    while !shared.stop.load(Ordering::Acquire) {
        let Some(bytes) = rpc::read_record(&mut stream, shared.config.max_record_bytes)? else {
            break;
        };
        let Some(request) = shared.enter()? else {
            let response = dispatch(&bytes, shared, false);
            rpc::write_record(&mut stream, &response)?;
            continue;
        };
        if let Some(completed) =
            batch::dispatch(&mut stream, &bytes, bytes.capacity(), peer.ip(), shared)?
        {
            let replies = completed.finish(bytes, request)?;
            for reply in replies {
                rpc::write_record(&mut stream, &reply)?;
            }
            continue;
        }
        let second = if pair::eligible(&bytes, &shared.config) {
            pair::receive::available(&mut stream, bytes.capacity(), &shared.config)?
        } else {
            None
        };
        let second_request = if second.is_some() {
            shared.pairs.received();
            shared.enter()?
        } else {
            None
        };
        let attempt = if let Some(second) = second.as_deref()
            && second_request.is_some()
        {
            pair::dispatch(&bytes, &second[4..], peer.ip(), shared)
        } else {
            None
        };
        let response = match attempt {
            Some(pair::Attempt::Pair(responses)) => {
                drop(request);
                drop(second_request);
                rpc::write_pair(&mut stream, &responses[0], &responses[1])?;
                continue;
            }
            Some(pair::Attempt::First(response)) => response,
            None => process(&bytes, peer.ip(), shared)?,
        };
        drop(request);
        rpc::write_record(&mut stream, &response)?;
        if let Some(second) = second {
            let response = if second_request.is_some() {
                process(&second[4..], peer.ip(), shared)?
            } else {
                dispatch(&second[4..], shared, false)
            };
            drop(second_request);
            rpc::write_record(&mut stream, &response)?;
        }
    }
    Ok(())
}

fn remember(
    replays: &mut VecDeque<Replay>,
    shared: &Shared,
    peer: IpAddr,
    digest: [u8; 32],
    response: &[u8],
) {
    while !replays.is_empty()
        && (replays.len() >= 128
            || replays.iter().map(|r| r.response.len()).sum::<usize>() + response.len()
                > shared.config.max_replay_bytes)
    {
        replays.pop_front();
    }
    if response.len() <= shared.config.max_replay_bytes {
        replays.push_back(Replay {
            peer,
            digest,
            response: response.to_vec(),
        });
    }
}

fn process(bytes: &[u8], peer: IpAddr, shared: &Shared) -> io::Result<Vec<u8>> {
    let response = if replay::uncached_read(bytes) {
        // READ is idempotent. Re-dispatch checks current state, UID and permissions each time,
        // without retaining file data or holding the replay-cache lock across filesystem I/O.
        dispatch(bytes, shared, true)
    } else {
        let digest = *blake3::hash(bytes).as_bytes();
        // Serialize duplicate detection with execution: two connections may retransmit
        // the same mutating COMPOUND before its first reply is written.
        let mut replays = shared
            .replays
            .lock()
            .map_err(|_| io::Error::other("NFS cache poisoned"))?;
        let cached = replays
            .iter()
            .find(|r| r.peer == peer && r.digest == digest)
            .map(|r| r.response.clone());
        let response = if let Some(cached) = cached {
            cached
        } else {
            let response = dispatch(bytes, shared, true);
            remember(&mut replays, shared, peer, digest, &response);
            response
        };
        drop(replays);
        response
    };
    Ok(response)
}

fn dispatch(bytes: &[u8], shared: &Shared, allow_state: bool) -> Vec<u8> {
    let xid = bytes
        .get(..4)
        .map(|b| u32::from_be_bytes(b.try_into().unwrap()))
        .unwrap_or(0);
    let mut header = Decoder::new(bytes);
    if header.u32().is_err() || header.u32() != Ok(0) {
        return rpc::accepted(xid, 4, &[]);
    }
    match header.u32() {
        Ok(2) => {}
        Ok(_) => return rpc::denied_version(xid),
        Err(_) => return rpc::accepted(xid, 4, &[]),
    }
    match header.u32() {
        Ok(100003) => {}
        Ok(_) => return rpc::accepted(xid, 1, &[]),
        Err(_) => return rpc::accepted(xid, 4, &[]),
    }
    match header.u32() {
        Ok(4) => {}
        Ok(_) => {
            let mut bounds = Encoder::default();
            bounds.u32(4);
            bounds.u32(4);
            return rpc::accepted(xid, 2, &bounds.bytes);
        }
        Err(_) => return rpc::accepted(xid, 4, &[]),
    }
    let call = match rpc::decode(bytes, shared.config.root_squash) {
        Ok(call) => call,
        Err(NfsError(WRONGSEC)) => return rpc::denied_auth(xid),
        Err(_) => return rpc::accepted(xid, 4, &[]),
    };
    if call.procedure == 0 {
        if !call.body.is_empty() {
            return rpc::accepted(call.xid, 4, &[]);
        }
        return rpc::accepted(call.xid, 0, &[]);
    }
    if call.procedure != 1 {
        return rpc::accepted(call.xid, 3, &[]);
    }
    if !allow_state {
        return rpc::accepted(call.xid, 0, &compound::paused(call.body));
    }
    let mut state = match shared.state.lock() {
        Ok(state) => state,
        Err(_) => return rpc::accepted(call.xid, 5, &[]),
    };
    let reply = compound::run(
        call.body,
        &call.principal,
        &mut state,
        shared.fs.as_ref(),
        &shared.config,
    );
    rpc::accepted(call.xid, 0, &reply)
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
