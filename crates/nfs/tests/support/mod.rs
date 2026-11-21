#![allow(dead_code)]
//! Independent NFSWolf v4 client codecs exercise the TCP server, not its own request parser.
use nfs::{
    filesystem::*,
    rpc,
    wire::{self, Encoder, NfsError, Result},
};
use nfs_v4::{
    ArgOp, CompoundArgs, CompoundRes, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData, Stateid4,
};
use onc_xdr::{Pack, Unpack};
use std::{
    collections::BTreeMap,
    io::Write,
    net::TcpStream,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

#[derive(Default)]
pub struct WriteGate {
    pub entered: AtomicBool,
    pub released: Mutex<bool>,
    pub changed: Condvar,
}

#[derive(Clone)]
pub struct Node {
    pub attrs: Attributes,
    pub parent: u64,
    pub bytes: Vec<u8>,
    pub children: BTreeMap<String, u64>,
    pub target: String,
    pub opens: usize,
}
type AdvisoryWriteWait = dyn Fn(u64, Duration) + Send + Sync;
pub struct MemoryFs {
    export_id: [u8; 16],
    pub nodes: Arc<Mutex<BTreeMap<u64, Node>>>,
    pub prepare_enabled: AtomicBool,
    pub prepare_failure: AtomicBool,
    pub late_group_denial: AtomicUsize,
    pub prepare_calls: AtomicUsize,
    pub prepared_publications: Arc<AtomicUsize>,
    pub write_gate: Mutex<Option<Arc<WriteGate>>>,
    pub single_write_wait: Mutex<Option<Box<AdvisoryWriteWait>>>,
    pub read_gate: Mutex<Option<Arc<WriteGate>>>,
    pub read_calls: AtomicUsize,
    pub read_pressure_at: AtomicUsize,
    pub pinned_reads: AtomicBool,
    pub open_calls: AtomicUsize,
    pub fail_open_at: AtomicUsize,
    pub pair_supported: AtomicBool,
    pub pair_calls: AtomicUsize,
    pub pair_lost_result: AtomicBool,
    pub write_calls: AtomicUsize,
    pub close_calls: AtomicUsize,
    pub fail_close: AtomicBool,
    pub batch_limit: AtomicUsize,
    pub batch_calls: AtomicUsize,
    pub batch_lost_result: AtomicBool,
    pub batch_invalid_counts: AtomicBool,
    pub batch_decline: AtomicBool,
    pub journal_group_outcome: Mutex<Option<Result<Vec<usize>>>>,
    pub buffers: Arc<BufferBudget>,
    pub getattr_calls: AtomicUsize,
    pub fsid_calls: AtomicUsize,
    pub export_calls: AtomicUsize,
    pub getattr_failures: AtomicUsize,
    pub fsid_failures: AtomicUsize,
    pub post_getattr_failures: AtomicUsize,
}

struct Pinned {
    bytes: Vec<u8>,
    gate: Option<Arc<WriteGate>>,
}

impl contracts::shard::ReadBody for Pinned {
    fn copy(
        self: Box<Self>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> model::Result<()> {
        if let Some(gate) = self.gate {
            gate.entered.store(true, Ordering::Release);
            let mut released = gate.released.lock().unwrap();
            while !*released {
                released = gate.changed.wait(released).unwrap();
            }
        }
        output.write_all(&self.bytes[offset as usize..(offset + length) as usize])?;
        Ok(())
    }
}
pub struct BufferBudget {
    pub used: AtomicUsize,
    pub peak: AtomicUsize,
    pub limit: AtomicUsize,
    pub reservations: AtomicUsize,
}
impl Default for BufferBudget {
    fn default() -> Self {
        Self {
            used: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            limit: AtomicUsize::new(usize::MAX),
            reservations: AtomicUsize::new(0),
        }
    }
}
struct BufferLease {
    budget: Arc<BufferBudget>,
    bytes: usize,
}
impl Drop for BufferLease {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}
struct ReadyWrites {
    nodes: Arc<Mutex<BTreeMap<u64, Node>>>,
    writes: Vec<(u64, u64, Vec<u8>)>,
    denied: usize,
    lost: bool,
    publications: Arc<AtomicUsize>,
    _lease: Box<dyn Send>,
}
impl nfs::PreparedWriteBatch for ReadyWrites {
    fn publish(self: Box<Self>, check: &dyn Fn(&Attributes) -> Result<()>) -> Result<Vec<usize>> {
        self.publish_group(check).map_err(|failure| match failure {
            WriteGroupError::Rejected { error, .. } | WriteGroupError::Failed(error) => error,
        })
    }
    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&Attributes) -> Result<()>,
    ) -> WriteGroupResult {
        let mut nodes = self.nodes.lock().unwrap();
        for &(inode, _, _) in &self.writes {
            let rejected = |error| WriteGroupError::Rejected { inode, error };
            let node = nodes
                .get(&inode)
                .ok_or_else(|| rejected(NfsError(wire::STALE)))?;
            let mut attrs = node.attrs.clone();
            if inode == self.denied as u64 {
                attrs.mode = 0;
            }
            check(&attrs).map_err(rejected)?;
        }
        self.publications.fetch_add(1, Ordering::Relaxed);
        let mut counts = Vec::new();
        for (inode, offset, bytes) in &self.writes {
            let node = nodes.get_mut(inode).unwrap();
            let end = *offset as usize + bytes.len();
            node.bytes.resize(node.bytes.len().max(end), 0);
            node.bytes[*offset as usize..end].copy_from_slice(bytes);
            node.attrs.size = node.bytes.len() as u64;
            node.attrs.change += 1;
            counts.push(bytes.len());
        }
        if self.lost {
            Err(WriteGroupError::Failed(NfsError(wire::IO)))
        } else {
            Ok(counts)
        }
    }
}
impl MemoryFs {
    pub fn new() -> Self {
        let time = Time::default();
        let root = Node {
            attrs: Attributes {
                inode: 1,
                generation: 1,
                kind: Kind::Directory,
                size: 0,
                mode: 0o755,
                uid: 1000,
                gid: 1000,
                nlink: 2,
                change: 1,
                atime: time,
                mtime: time,
                ctime: time,
                exclusive_verifier: None,
            },
            parent: 1,
            bytes: Vec::new(),
            children: BTreeMap::new(),
            target: String::new(),
            opens: 0,
        };
        Self {
            export_id: [7; 16],
            nodes: Arc::new(Mutex::new(BTreeMap::from([(1, root)]))),
            prepare_enabled: AtomicBool::new(false),
            prepare_failure: AtomicBool::new(false),
            late_group_denial: AtomicUsize::new(0),
            prepare_calls: AtomicUsize::new(0),
            prepared_publications: Arc::new(AtomicUsize::new(0)),
            write_gate: Mutex::new(None),
            single_write_wait: Mutex::new(None),
            read_gate: Mutex::new(None),
            read_calls: AtomicUsize::new(0),
            read_pressure_at: AtomicUsize::new(0),
            pinned_reads: AtomicBool::new(false),
            open_calls: AtomicUsize::new(0),
            fail_open_at: AtomicUsize::new(0),
            pair_supported: AtomicBool::new(false),
            pair_calls: AtomicUsize::new(0),
            pair_lost_result: AtomicBool::new(false),
            write_calls: AtomicUsize::new(0),
            close_calls: AtomicUsize::new(0),
            fail_close: AtomicBool::new(false),
            batch_limit: AtomicUsize::new(0),
            batch_calls: AtomicUsize::new(0),
            batch_lost_result: AtomicBool::new(false),
            batch_invalid_counts: AtomicBool::new(false),
            batch_decline: AtomicBool::new(false),
            journal_group_outcome: Mutex::new(None),
            buffers: Arc::new(BufferBudget::default()),
            getattr_calls: AtomicUsize::new(0),
            fsid_calls: AtomicUsize::new(0),
            export_calls: AtomicUsize::new(0),
            getattr_failures: AtomicUsize::new(0),
            fsid_failures: AtomicUsize::new(0),
            post_getattr_failures: AtomicUsize::new(0),
        }
    }

    pub fn with_export_id(mut self, export_id: [u8; 16]) -> Self {
        self.export_id = export_id;
        self
    }
}
impl FileSystem for MemoryFs {
    fn export_id(&self) -> [u8; 16] {
        self.export_calls.fetch_add(1, Ordering::Relaxed);
        self.export_id
    }
    fn fsid(&self, _: u64) -> Result<[u8; 16]> {
        self.fsid_calls.fetch_add(1, Ordering::Relaxed);
        if self
            .fsid_failures
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(NfsError(wire::IO));
        }
        Ok(self.export_id)
    }
    fn root(&self) -> u64 {
        1
    }
    fn getattr(&self, inode: u64) -> Result<Attributes> {
        self.getattr_calls.fetch_add(1, Ordering::Relaxed);
        if self
            .getattr_failures
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(NfsError(wire::IO));
        }
        self.nodes
            .lock()
            .unwrap()
            .get(&inode)
            .map(|n| n.attrs.clone())
            .ok_or(NfsError(wire::NOENT))
    }
    fn lookup(&self, directory: u64, name: &str) -> Result<u64> {
        self.nodes
            .lock()
            .unwrap()
            .get(&directory)
            .and_then(|n| n.children.get(name))
            .copied()
            .ok_or(NfsError(wire::NOENT))
    }
    fn parent(&self, inode: u64) -> Result<u64> {
        self.nodes
            .lock()
            .unwrap()
            .get(&inode)
            .map(|n| n.parent)
            .ok_or(NfsError(wire::NOENT))
    }
    fn readdir(&self, directory: u64, after: u64, limit: usize) -> Result<DirectoryPage> {
        let nodes = self.nodes.lock().unwrap();
        let node = nodes.get(&directory).ok_or(NfsError(wire::NOENT))?;
        let entries: Vec<_> = node
            .children
            .iter()
            .enumerate()
            .filter(|(i, _)| (*i as u64 + 1) > after)
            .take(limit)
            .map(|(i, (name, inode))| DirectoryEntry {
                cookie: i as u64 + 1,
                name: name.clone(),
                inode: *inode,
            })
            .collect();
        let eof = entries.last().map_or(after, |e| e.cookie) >= node.children.len() as u64;
        Ok(DirectoryPage { entries, eof })
    }
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: Kind,
        set: &SetAttributes,
        verifier: Option<[u8; 8]>,
    ) -> Result<u64> {
        let mut nodes = self.nodes.lock().unwrap();
        if nodes[&directory].children.contains_key(name) {
            return Err(NfsError(wire::EXIST));
        }
        let inode = nodes.keys().next_back().copied().unwrap_or(1) + 1;
        let mut attrs = nodes[&1].attrs.clone();
        attrs.inode = inode;
        attrs.kind = kind;
        attrs.mode = set.mode.unwrap_or(0o600);
        attrs.uid = set.uid.unwrap_or(1000);
        attrs.gid = set.gid.unwrap_or(1000);
        attrs.nlink = 1;
        attrs.exclusive_verifier = verifier;
        let bytes = vec![0; set.size.unwrap_or(0) as usize];
        attrs.size = bytes.len() as u64;
        nodes.insert(
            inode,
            Node {
                attrs,
                parent: directory,
                bytes,
                children: BTreeMap::new(),
                target: set.symlink_target.clone().unwrap_or_default(),
                opens: 0,
            },
        );
        let parent = nodes.get_mut(&directory).unwrap();
        parent.children.insert(name.to_owned(), inode);
        parent.attrs.change += 1;
        Ok(inode)
    }
    fn remove(&self, directory: u64, name: &str) -> Result<()> {
        let mut nodes = self.nodes.lock().unwrap();
        let inode = nodes
            .get_mut(&directory)
            .ok_or(NfsError(wire::NOENT))?
            .children
            .remove(name)
            .ok_or(NfsError(wire::NOENT))?;
        let node = nodes.get_mut(&inode).unwrap();
        if !node.children.is_empty() {
            return Err(NfsError(wire::NOTEMPTY));
        }
        node.attrs.nlink -= 1;
        if node.opens == 0 {
            nodes.remove(&inode);
        }
        nodes.get_mut(&directory).unwrap().attrs.change += 1;
        Ok(())
    }
    fn rename(&self, from: u64, source: &str, to: u64, target: &str) -> Result<()> {
        let mut nodes = self.nodes.lock().unwrap();
        let inode = nodes
            .get_mut(&from)
            .ok_or(NfsError(wire::NOENT))?
            .children
            .remove(source)
            .ok_or(NfsError(wire::NOENT))?;
        nodes
            .get_mut(&to)
            .unwrap()
            .children
            .insert(target.to_owned(), inode);
        nodes.get_mut(&inode).unwrap().parent = to;
        nodes.get_mut(&from).unwrap().attrs.change += 1;
        nodes.get_mut(&to).unwrap().attrs.change += 1;
        Ok(())
    }
    fn read(&self, inode: u64, offset: u64, out: &mut [u8]) -> Result<usize> {
        let call = 1 + self.read_calls.fetch_add(1, Ordering::AcqRel);
        let gate = self.read_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.entered.store(true, Ordering::Release);
            let mut released = gate.released.lock().unwrap();
            while !*released {
                released = gate.changed.wait(released).unwrap();
            }
        }
        if call == self.read_pressure_at.load(Ordering::Acquire) {
            return Err(NfsError(wire::DELAY));
        }
        let nodes = self.nodes.lock().unwrap();
        let node = nodes.get(&inode).ok_or(NfsError(wire::NOENT))?;
        let start = (offset as usize).min(node.bytes.len());
        let len = out.len().min(node.bytes.len() - start);
        out[..len].copy_from_slice(&node.bytes[start..start + len]);
        Ok(len)
    }
    fn prepare_read(&self, inode: u64) -> Option<Result<ReadPreparation>> {
        if !self.pinned_reads.load(Ordering::Acquire) {
            return None;
        }
        Some((|| {
            let nodes = self.nodes.lock().unwrap();
            let node = nodes.get(&inode).ok_or(NfsError(wire::NOENT))?;
            Ok(ReadPreparation {
                attributes: node.attrs.clone(),
                body: Some(Box::new(Pinned {
                    bytes: node.bytes.clone(),
                    gate: self.read_gate.lock().unwrap().clone(),
                })),
            })
        })())
    }
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        self.write_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(gate) = self.write_gate.lock().unwrap().clone() {
            gate.entered.store(true, Ordering::Release);
            let mut released = gate.released.lock().unwrap();
            while !*released {
                released = gate.changed.wait(released).unwrap();
            }
        }
        let mut nodes = self.nodes.lock().unwrap();
        let node = nodes.get_mut(&inode).ok_or(NfsError(wire::NOENT))?;
        let end = offset as usize + input.len();
        node.bytes.resize(node.bytes.len().max(end), 0);
        node.bytes[offset as usize..end].copy_from_slice(input);
        node.attrs.size = node.bytes.len() as u64;
        node.attrs.change += 1;
        Ok(input.len())
    }
    fn write_pair(
        &self,
        inode: u64,
        a: u64,
        first: &[u8],
        b: u64,
        second: &[u8],
    ) -> Option<Result<[usize; 2]>> {
        if !self.pair_supported.load(Ordering::Relaxed) {
            return None;
        }
        self.pair_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(gate) = self.write_gate.lock().unwrap().clone() {
            gate.entered.store(true, Ordering::Release);
            let mut released = gate.released.lock().unwrap();
            while !*released {
                released = gate.changed.wait(released).unwrap();
            }
        }
        let mut nodes = self.nodes.lock().unwrap();
        let Some(node) = nodes.get_mut(&inode) else {
            return Some(Err(NfsError(wire::NOENT)));
        };
        for (offset, input) in [(a, first), (b, second)] {
            let end = offset as usize + input.len();
            node.bytes.resize(node.bytes.len().max(end), 0);
            node.bytes[offset as usize..end].copy_from_slice(input);
            node.attrs.size = node.bytes.len() as u64;
            node.attrs.change += 1;
        }
        Some(if self.pair_lost_result.load(Ordering::Relaxed) {
            Err(NfsError(wire::IO))
        } else {
            Ok([first.len(), second.len()])
        })
    }
    fn write_batch_limit(&self, _: u64) -> Option<Result<usize>> {
        let limit = self.batch_limit.load(Ordering::Relaxed);
        (limit != 0).then_some(Ok(limit))
    }
    fn reserve_write_buffer(&self, _: u64, bytes: usize) -> Option<Result<Box<dyn Send>>> {
        if self.batch_limit.load(Ordering::Relaxed) <= 2 {
            return None;
        }
        self.buffers.reservations.fetch_add(1, Ordering::Relaxed);
        let mut used = self.buffers.used.load(Ordering::Acquire);
        loop {
            let next = used.checked_add(bytes)?;
            if next > self.buffers.limit.load(Ordering::Acquire) {
                return None;
            }
            match self.buffers.used.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.buffers.peak.fetch_max(next, Ordering::Relaxed);
                    break;
                }
                Err(now) => used = now,
            }
        }
        Some(Ok(Box::new(BufferLease {
            budget: self.buffers.clone(),
            bytes,
        })))
    }
    fn wait_for_single_write_capacity(&self, inode: u64, timeout: Duration) {
        if let Some(wait) = self.single_write_wait.lock().unwrap().as_ref() {
            wait(inode, timeout);
        }
    }
    fn prepare_write_batch(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
    ) -> Option<Result<Box<dyn nfs::PreparedWriteBatch>>> {
        if !self.prepare_enabled.load(Ordering::Relaxed) {
            return None;
        }
        self.prepare_calls.fetch_add(1, Ordering::Relaxed);
        if self.prepare_failure.load(Ordering::Relaxed) {
            return Some(Err(NfsError(wire::IO)));
        }
        let lease = match self
            .reserve_write_buffer(inode, writes.iter().map(|(_, b)| b.len() + 1024).sum())?
        {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        Some(Ok(Box::new(ReadyWrites {
            nodes: self.nodes.clone(),
            writes: writes
                .iter()
                .map(|(o, b)| (inode, *o, b.to_vec()))
                .collect(),
            denied: 0,
            lost: false,
            publications: self.prepared_publications.clone(),
            _lease: lease,
        })))
    }
    fn can_group_writes(&self, _: u64, _: u64) -> bool {
        self.prepare_enabled.load(Ordering::Relaxed)
    }
    fn prepare_write_group(
        &self,
        writes: &[(u64, u64, &[u8])],
    ) -> Option<Result<Box<dyn nfs::PreparedWriteBatch>>> {
        let lease = self.reserve_write_buffer(
            writes.first()?.0,
            writes.iter().map(|(_, _, data)| data.len() + 1024).sum(),
        )?;
        Some(lease.map(|lease| {
            Box::new(ReadyWrites {
                nodes: self.nodes.clone(),
                writes: writes
                    .iter()
                    .map(|(i, o, b)| (*i, *o, b.to_vec()))
                    .collect(),
                denied: self.late_group_denial.load(Ordering::Relaxed),
                lost: self.batch_lost_result.load(Ordering::Relaxed),
                publications: self.prepared_publications.clone(),
                _lease: lease,
            }) as Box<dyn nfs::PreparedWriteBatch>
        }))
    }
    fn write_journal_group_checked(
        &self,
        inode: u64,
        _: &[(u64, &[u8])],
        check: &dyn Fn(&Attributes) -> Result<()>,
    ) -> Option<Result<Vec<usize>>> {
        let outcome = self.journal_group_outcome.lock().unwrap().take()?;
        Some(
            self.getattr(inode)
                .and_then(|attrs| check(&attrs))
                .and(outcome),
        )
    }

    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        if self.batch_limit.load(Ordering::Relaxed) <= 2
            || self.batch_decline.load(Ordering::Relaxed)
        {
            return None;
        }
        self.batch_calls.fetch_add(1, Ordering::Relaxed);
        if let Some(gate) = self.write_gate.lock().unwrap().clone() {
            gate.entered.store(true, Ordering::Release);
            let mut released = gate.released.lock().unwrap();
            while !*released {
                released = gate.changed.wait(released).unwrap();
            }
        }
        let mut nodes = self.nodes.lock().unwrap();
        let node = nodes.get_mut(&inode)?;
        for (offset, bytes) in writes {
            let end = *offset as usize + bytes.len();
            node.bytes.resize(node.bytes.len().max(end), 0);
            node.bytes[*offset as usize..end].copy_from_slice(bytes);
            node.attrs.size = node.bytes.len() as u64;
            node.attrs.change += 1;
        }
        self.getattr_failures.store(
            self.post_getattr_failures.load(Ordering::Relaxed),
            Ordering::Release,
        );
        Some(if self.batch_lost_result.load(Ordering::Relaxed) {
            Err(NfsError(wire::IO))
        } else if self.batch_invalid_counts.load(Ordering::Relaxed) {
            Ok(vec![1])
        } else {
            Ok(writes.iter().map(|(_, bytes)| bytes.len()).collect())
        })
    }
    fn setattr(&self, inode: u64, set: &SetAttributes) -> Result<()> {
        let mut nodes = self.nodes.lock().unwrap();
        let node = nodes.get_mut(&inode).ok_or(NfsError(wire::NOENT))?;
        if let Some(size) = set.size {
            node.bytes.resize(size as usize, 0);
            node.attrs.size = size;
        }
        if let Some(mode) = set.mode {
            node.attrs.mode = mode;
        }
        if let Some(uid) = set.uid {
            node.attrs.uid = uid;
        }
        if let Some(gid) = set.gid {
            node.attrs.gid = gid;
        }
        node.attrs.change += 1;
        Ok(())
    }
    fn commit(&self, _: u64, _: u64, _: u32) -> Result<()> {
        Ok(())
    }
    fn readlink(&self, inode: u64) -> Result<String> {
        self.nodes
            .lock()
            .unwrap()
            .get(&inode)
            .map(|n| n.target.clone())
            .ok_or(NfsError(wire::NOENT))
    }
    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()> {
        let mut nodes = self.nodes.lock().unwrap();
        if nodes[&directory].children.contains_key(name) {
            return Err(NfsError(wire::EXIST));
        }
        nodes
            .get_mut(&directory)
            .unwrap()
            .children
            .insert(name.to_owned(), inode);
        nodes
            .get_mut(&inode)
            .ok_or(NfsError(wire::NOENT))?
            .attrs
            .nlink += 1;
        Ok(())
    }
    fn open(&self, inode: u64) -> Result<()> {
        let number = self.open_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if number == self.fail_open_at.load(Ordering::SeqCst) {
            return Err(NfsError(wire::RESOURCE));
        }
        self.nodes
            .lock()
            .unwrap()
            .get_mut(&inode)
            .ok_or(NfsError(wire::NOENT))?
            .opens += 1;
        Ok(())
    }
    fn close(&self, inode: u64) -> Result<()> {
        self.close_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_close.load(Ordering::Relaxed) {
            return Err(NfsError(wire::IO));
        }
        let mut nodes = self.nodes.lock().unwrap();
        let node = nodes.get_mut(&inode).ok_or(NfsError(wire::NOENT))?;
        node.opens -= 1;
        if node.opens == 0 && node.attrs.nlink == 0 {
            nodes.remove(&inode);
        }
        Ok(())
    }
}

pub struct Client {
    pub socket: TcpStream,
    pub xid: u32,
    pub uid: u32,
}
impl Client {
    pub fn connect(address: std::net::SocketAddr) -> Self {
        let socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        Self {
            socket,
            xid: 1,
            uid: 1000,
        }
    }
    pub fn call(&mut self, ops: Vec<ArgOp>) -> CompoundRes {
        let args = CompoundArgs {
            tag: "independent-client".into(),
            minorversion: 0,
            ops,
        };
        let mut body = Vec::new();
        args.pack(&mut body).unwrap();
        let bytes = self.raw(&body, None);
        let mut input = &bytes[24..];
        let (response, _) = CompoundRes::unpack(&mut input).unwrap();
        // NFSWolf's result decoder stops at any nonzero status. RFC 7531 has
        // payloads for LOCK/LOCKT DENIED and SETATTR errors, so verify those here.
        if response.status == wire::DENIED {
            assert!(matches!(
                response.results.last().map(|op| op.op_code),
                Some(12 | 13)
            ));
            u64::unpack(&mut input).unwrap();
            assert_ne!(u64::unpack(&mut input).unwrap().0, 0);
            assert!((1..=4).contains(&u32::unpack(&mut input).unwrap().0));
            u64::unpack(&mut input).unwrap();
            onc_xdr::Opaque::unpack(&mut input).unwrap();
        } else if response.status != 0 && response.results.last().is_some_and(|op| op.op_code == 34)
        {
            let (count, _) = u32::unpack(&mut input).unwrap();
            assert!(count <= 2);
            for _ in 0..count {
                u32::unpack(&mut input).unwrap();
            }
        }
        assert!(input.is_empty(), "reply had trailing XDR bytes");
        response
    }
    pub fn raw(&mut self, body: &[u8], fixed_xid: Option<u32>) -> Vec<u8> {
        let xid = fixed_xid.unwrap_or(self.xid);
        self.xid += 1;
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.string("test");
        auth.u32(self.uid);
        auth.u32(self.uid);
        auth.u32(0);
        let mut call = Encoder::default();
        for value in [xid, 0, 2, 100003, 4, 1, 1] {
            call.u32(value);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.fixed(body);
        let split = call.bytes.len() / 2;
        self.socket
            .write_all(&(split as u32).to_be_bytes())
            .unwrap();
        self.socket.write_all(&call.bytes[..split]).unwrap();
        self.socket
            .write_all(&((call.bytes.len() - split) as u32 | 0x80000000).to_be_bytes())
            .unwrap();
        self.socket.write_all(&call.bytes[split..]).unwrap();
        rpc::read_record(&mut self.socket, 1024 * 1024)
            .unwrap()
            .unwrap()
    }
    pub fn identity(&mut self, name: &[u8]) -> u64 {
        let response = self.call(vec![ArgOp::Setclientid {
            client_verifier: [4; 8],
            client_id: name.to_vec(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }]);
        assert_eq!(response.status, 0);
        let ResOpData::Setclientid {
            clientid,
            confirm_verifier,
        } = response.results[0].data
        else {
            panic!("missing client identity")
        };
        assert_eq!(
            self.call(vec![ArgOp::SetclientidConfirm {
                clientid,
                verifier: confirm_verifier
            }])
            .status,
            0
        );
        clientid
    }
    pub fn root(&mut self) -> Vec<u8> {
        let response = self.call(vec![ArgOp::Putrootfh, ArgOp::Getfh]);
        assert_eq!(response.status, 0);
        let ResOpData::Fh(handle) = &response.results[1].data else {
            panic!()
        };
        handle.clone()
    }
}
pub fn state_bytes(id: Stateid4) -> [u8; 16] {
    let mut bytes = Vec::new();
    id.pack(&mut bytes).unwrap();
    bytes.try_into().unwrap()
}
pub fn opened(response: &CompoundRes) -> Stateid4 {
    assert_eq!(response.status, 0, "{response:?}");
    let ResOpData::Open { stateid, .. } = response.results[1].data else {
        panic!()
    };
    stateid
}

pub fn open_existing(
    client: &mut Client,
    root: &[u8],
    client_id: u64,
    name: &str,
    owner: &[u8],
) -> (Vec<u8>, Stateid4) {
    let response = client.call(vec![
        ArgOp::Putfh(root.to_vec()),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: client_id,
                owner: owner.to_vec(),
            },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Null(name.into()),
        },
        ArgOp::Getfh,
    ]);
    let state = opened(&response);
    let ResOpData::Fh(file) = &response.results[2].data else {
        panic!()
    };
    let file = file.clone();
    let response = client.call(vec![
        ArgOp::Putfh(file.clone()),
        ArgOp::OpenConfirm {
            stateid: state_bytes(state),
            seqid: 1,
        },
    ]);
    assert_eq!(response.status, 0);
    let ResOpData::Stateid(state) = response.results[1].data else {
        panic!()
    };
    (file, state)
}
