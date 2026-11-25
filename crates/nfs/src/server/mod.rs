//! Bounded TCP workers and export policy. AUTH_SYS is for explicitly trusted peers.
mod batch;
mod compound;
mod stable_write;
mod state_io;
pub use batch::BatchStats;
#[cfg(test)]
pub(crate) use compound::run as test_compound;
mod operations;
mod pair;
mod reads;
mod replay;
pub use pair::PairStats;

use crate::{filesystem::FileSystem, replay_log::ReplayLog, rpc, state::State, wire::*};
use std::{
    collections::BTreeMap,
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
    pub node_credits: Option<Arc<contracts::admission::Credits>>,
    /// AUTH_SYS has no cryptographic authentication; only these exact peer IPs or CIDRs are exported.
    pub allowed_peers: Vec<IpAddr>,
    /// Optional explicit CIDR allowlist (`(network_ip, prefix_len)`) paired with `allowed_peers`.
    pub allowed_peer_cidrs: Vec<(IpAddr, u8)>,
    pub root_squash: bool,
    pub read_only: bool,
    pub cross_inode_write_groups: bool,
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
            .field("allowed_peer_cidrs", &self.allowed_peer_cidrs)
            .field("root_squash", &self.root_squash)
            .field("read_only", &self.read_only)
            .field("cross_inode_write_groups", &self.cross_inode_write_groups)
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
            node_credits: None,
            allowed_peers: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ],
            allowed_peer_cidrs: Vec::new(),
            root_squash: true,
            read_only: false,
            cross_inode_write_groups: false,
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
        let mut cidrs = self.allowed_peer_cidrs.clone();
        cidrs.sort_unstable();
        cidrs.dedup();
        for (net, prefix) in cidrs {
            match net {
                IpAddr::V4(ip) => {
                    hash.update(&[14, prefix]);
                    hash.update(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    hash.update(&[16, prefix]);
                    hash.update(&ip.octets());
                }
            }
        }
        *hash.finalize().as_bytes()
    }
    pub fn allows_peer(&self, peer: IpAddr) -> bool {
        if self.allowed_peers.contains(&peer) {
            return true;
        }
        self.allowed_peer_cidrs
            .iter()
            .any(|&(net, prefix)| cidr_contains(net, prefix, peer))
    }
    fn validate(&self) -> io::Result<()> {
        let total_peers = self.allowed_peers.len() + self.allowed_peer_cidrs.len();
        let bad_cidr = self
            .allowed_peer_cidrs
            .iter()
            .any(|&(net, prefix)| match net {
                IpAddr::V4(_) => prefix > 32,
                IpAddr::V6(_) => prefix > 128,
            });
        if total_peers == 0
            || total_peers > 256
            || bad_cidr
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
            || self.lease.as_millis() == 0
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
                                connection(stream, peer, &shared)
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

use model::io::trace::{self as request_trace, Operation, Stage, Trace};

fn connection(mut stream: TcpStream, peer: SocketAddr, shared: &Shared) -> io::Result<()> {
    while !shared.stop.load(Ordering::Acquire) {
        let mut credit = None::<contracts::admission::Credit>;
        let mut trace = None;
        let bytes = if shared.config.node_credits.is_some() || request_trace::enabled() {
            rpc::read_record_reserved(
                &mut stream,
                shared.config.max_record_bytes,
                Some(&mut |received| {
                    if trace.is_none() {
                        trace = Trace::begin(model::io::Class::Nfs, Operation::Other);
                    }
                    let Some(node) = &shared.config.node_credits else {
                        return Ok(());
                    };
                    let bytes = received.saturating_add(shared.config.max_reply_bytes);
                    let result = match &mut credit {
                        Some(credit) => credit.extend_bytes(bytes),
                        None => {
                            let _waiting = trace.as_ref().map(|trace| trace.span(Stage::SlotWait));
                            node.acquire_until(
                                model::io::Class::Nfs,
                                bytes,
                                std::time::Instant::now() + shared.config.connection_timeout,
                            )
                            .map(|lease| {
                                if let Some(trace) = &trace {
                                    trace.mark(Stage::Admitted);
                                }
                                credit = Some(lease.observe(trace.as_ref()));
                            })
                        }
                    };
                    result.map_err(|_| {
                        io::Error::new(io::ErrorKind::WouldBlock, "NFS record credits unavailable")
                    })
                }),
            )?
        } else {
            rpc::read_record(&mut stream, shared.config.max_record_bytes)?
        };
        let Some(bytes) = bytes else {
            break;
        };
        if let Some(trace) = &trace {
            mark_record_ready(trace, &bytes);
            trace.mark(Stage::WorkerStart);
        }
        request_trace::with_trace(trace.clone(), || {
            serve_record(&mut stream, peer.ip(), shared, bytes, trace.as_ref())
        })?;
    }
    Ok(())
}

fn serve_record(
    stream: &mut TcpStream,
    peer: IpAddr,
    shared: &Shared,
    bytes: Vec<u8>,
    trace: Option<&Arc<Trace>>,
) -> io::Result<()> {
    let Some(request) = shared.enter()? else {
        let response = dispatch(&bytes, shared, false);
        send_record(stream, &response, trace)?;
        return Ok(());
    };
    let Some(request) = reads::try_serve(&bytes, stream, shared, request, trace)? else {
        return Ok(());
    };
    let digest = *blake3::hash(&bytes).as_bytes();
    if let Some(response) = shared.replays.lookup(peer, digest)? {
        if let Some(trace) = trace
            && pair::shape::parse(&bytes, &shared.config).is_some()
        {
            trace.set_operation(Operation::Write);
        }
        drop(request);
        return send_record(stream, &response, trace);
    }
    if let Some(completed) =
        batch::dispatch(stream, &bytes, digest, bytes.capacity(), peer, shared)?
    {
        if let Some(trace) = trace {
            trace.set_operation(Operation::Write);
        }
        mark_reply(trace);
        let _send = trace.map(|trace| trace.span(Stage::Send));
        completed.send(bytes, request, stream)?;
        mark_sent(trace);
        return Ok(());
    }
    let is_write = pair::shape::parse(&bytes, &shared.config).is_some();
    if is_write && let Some(trace) = trace {
        trace.set_operation(Operation::Write);
    }
    let mut extra = is_write.then(|| shared.extra_record_credits(1)).flatten();
    let second = if extra.is_some() {
        pair::receive::available(stream, bytes.capacity(), &shared.config)?
    } else {
        None
    };
    if second.is_none() {
        drop(extra.take());
    }
    let second_request = if second.is_some() {
        shared.pairs.received();
        shared.enter()?
    } else {
        None
    };
    let attempt = if let Some(second) = second.as_deref()
        && second_request.is_some()
    {
        pair::dispatch(&bytes, &second[4..], digest, peer, shared)?
    } else {
        None
    };
    let second_trace = if trace.is_some() && !matches!(&attempt, Some(pair::Attempt::Pair(_))) {
        second.as_deref().and_then(|frame| {
            let trace = Trace::begin(model::io::Class::Nfs, Operation::Other)?;
            mark_record_ready(&trace, &frame[4..]);
            Some(trace)
        })
    } else {
        None
    };
    let response = match attempt {
        Some(pair::Attempt::Pair(responses)) => {
            drop(request);
            drop(second_request);
            send_pair(stream, &responses[0], &responses[1], trace)?;
            return Ok(());
        }
        Some(pair::Attempt::First(response)) => response,
        None => process_miss(&bytes, peer, digest, shared, trace.map(Arc::as_ref))?,
    };
    drop(request);
    send_record(stream, &response, trace)?;
    if let Some(second) = second {
        request_trace::with_trace(second_trace.clone(), || {
            if let Some(trace) = &second_trace {
                trace.mark(Stage::WorkerStart);
            }
            let bytes = &second[4..];
            let response = if let Some(request) = second_request {
                let Some(request) =
                    reads::try_serve(bytes, stream, shared, request, second_trace.as_ref())?
                else {
                    return Ok(());
                };
                let response = process(bytes, peer, shared, second_trace.as_deref())?;
                drop(request);
                response
            } else {
                dispatch(bytes, shared, false)
            };
            send_record(stream, &response, second_trace.as_ref())
        })?;
    }
    Ok(())
}

fn mark_record_ready(trace: &Trace, bytes: &[u8]) {
    if let Some(xid) = bytes.get(..4) {
        trace.set_xid(u32::from_be_bytes(xid.try_into().unwrap()));
    }
    trace.mark(Stage::BodyReady);
    trace.mark_nfs_received();
}

fn mark_reply(trace: Option<&Arc<Trace>>) {
    if let Some(trace) = trace {
        trace.mark(Stage::WorkerDone);
        trace.mark(Stage::ReplyReady);
    }
}

fn mark_sent(trace: Option<&Arc<Trace>>) {
    if let Some(trace) = trace {
        trace.mark(Stage::ReplySent);
    }
}

fn send_record(stream: &mut TcpStream, bytes: &[u8], trace: Option<&Arc<Trace>>) -> io::Result<()> {
    mark_reply(trace);
    let _send = trace.map(|trace| trace.span(Stage::Send));
    rpc::write_record(stream, bytes)?;
    mark_sent(trace);
    Ok(())
}

fn send_pair(
    stream: &mut TcpStream,
    first: &[u8],
    second: &[u8],
    trace: Option<&Arc<Trace>>,
) -> io::Result<()> {
    mark_reply(trace);
    let _send = trace.map(|trace| trace.span(Stage::Send));
    rpc::write_pair(stream, first, second)?;
    mark_sent(trace);
    Ok(())
}

impl Shared {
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

fn process(
    bytes: &[u8],
    peer: IpAddr,
    shared: &Shared,
    trace: Option<&Trace>,
) -> io::Result<Vec<u8>> {
    let digest = *blake3::hash(bytes).as_bytes();
    if let Some(response) = shared.replays.lookup(peer, digest)? {
        return Ok(response);
    }
    process_miss(bytes, peer, digest, shared, trace)
}

fn process_miss(
    bytes: &[u8],
    peer: IpAddr,
    digest: [u8; 32],
    shared: &Shared,
    trace: Option<&Trace>,
) -> io::Result<Vec<u8>> {
    if let Some(response) = stable_write::try_execute(bytes, peer, digest, shared, trace)? {
        return Ok(response);
    }
    let execute = shared.replays.exclusive()?;
    // A concurrent retransmission might have published while this request waited.
    if let Some(response) = execute.lookup(peer, digest)? {
        return Ok(response);
    }
    if let Some(trace) = trace {
        trace.mark_nfs_replay_claim();
    }
    let response = dispatch(bytes, shared, true);
    execute.remember(peer, [(digest, response.as_slice())])?;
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
    let trace = request_trace::current();
    let state_wait = trace.as_ref().map(|trace| trace.span(Stage::NfsStateWait));
    let mut state = match shared.state.lock() {
        Ok(state) => state,
        Err(_) => return rpc::accepted(call.xid, 5, &[]),
    };
    drop(state_wait);
    let _state_held = trace.as_ref().map(|trace| trace.span(Stage::NfsStateHeld));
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

fn cidr_contains(net: IpAddr, prefix: u8, peer: IpAddr) -> bool {
    match (net, peer) {
        (IpAddr::V4(net), IpAddr::V4(peer)) => {
            if prefix > 32 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(net) & mask) == (u32::from(peer) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(peer)) => {
            if prefix > 128 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(net) & mask) == (u128::from(peer) & mask)
        }
        _ => false,
    }
}
