//! A single spare reader per listener overlaps ready READs without growing a queue.
use super::{Request, Shared, operations, pair::receive::nonblocking, replay::Read};
use crate::{
    filesystem::{FileSystem, ReadPreparation},
    state::State,
    wire::*,
};
use contracts::shard::ReadBody;
use std::{
    io::{self, Cursor, Read as _},
    net::TcpStream,
    sync::{Arc, OnceLock, mpsc},
    thread::{self, JoinHandle},
};

const COMPOUND_STATUS: std::ops::Range<usize> = 24..28;

/// Execute one already buffered READ ahead of a WRITE on a different inode.
/// Execution stays serial under the first request's slot, and the extra buffer is charged.
pub(super) fn before_independent_write(
    stream: &mut TcpStream,
    first: &[u8],
    shared: &Shared,
) -> io::Result<()> {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if !*ENABLED.get_or_init(|| {
        std::env::var_os("GAMJA_NFS_INDEPENDENT_READ_FIRST").is_some_and(|v| v == "1")
    }) {
        return Ok(());
    }
    let Some(node) = &shared.config.node_credits else {
        return Ok(());
    };
    let Some(write) = super::pair::shape::parse(first, &shared.config) else {
        return Ok(());
    };
    let mut frame = [0; 1536];
    let Some(size) = ready(stream, &mut frame)? else {
        return Ok(());
    };
    if !can_pass(&write, &frame[4..size], &shared.config) {
        return Ok(());
    }
    let Some(credit) =
        node.try_reserve_bytes(model::io::Class::Nfs, size + shared.config.max_reply_bytes)
    else {
        return Ok(());
    };
    let Some(request) = shared.enter()? else {
        return Ok(());
    };
    let trace = super::Trace::begin(model::io::Class::Nfs, super::Operation::Read);
    let _credit = credit.observe(trace.as_ref());
    if let Some(trace) = &trace {
        trace.mark(super::Stage::BytesAdmitted);
    }
    stream.read_exact(&mut frame[..size])?;
    let bytes = &frame[4..size];
    let read = Read::decode(bytes).map_err(io::Error::other)?;
    if let Some(trace) = &trace {
        trace.set_xid(u32::from_be_bytes(bytes[..4].try_into().unwrap()));
        trace.mark(super::Stage::BodyReady);
        trace.mark(super::Stage::WorkerStart);
    }
    super::request_trace::with_trace(trace.clone(), || {
        serve(read, stream, shared, request, trace.as_ref(), false)
    })
}

fn can_pass(write: &super::pair::shape::Write<'_>, bytes: &[u8], config: &super::Config) -> bool {
    let Ok(read) = Read::decode(bytes) else {
        return false;
    };
    if write.handle[..8] == read.handle[..8] {
        return false;
    }
    if read.call.xid == write.xid {
        return false;
    }
    let principal = read.call.principal(config.root_squash);
    principal.uid == write.principal.uid
        && principal.gid == write.principal.gid
        && principal.groups == write.principal.groups
}

pub(super) struct Lane {
    input: Option<mpsc::SyncSender<Reply>>,
    output: mpsc::Receiver<ReadResult>,
    worker: Option<JoinHandle<()>>,
}

impl Lane {
    fn start(fs: Arc<dyn FileSystem>) -> io::Result<Self> {
        let (input, jobs) = mpsc::sync_channel::<Reply>(1);
        let (results, output) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("nfs-read".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                while let Ok(job) = jobs.recv() {
                    if results
                        .send(model::io::with_class(model::io::Class::Nfs, || {
                            job.run(fs.as_ref())
                        }))
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            input: Some(input),
            output,
            worker: Some(worker),
        })
    }
}

impl Drop for Lane {
    fn drop(&mut self) {
        drop(self.input.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) fn serve(
    shape: Read<'_>,
    stream: &mut TcpStream,
    shared: &Shared,
    request: Request<'_>,
    trace: Option<&Arc<super::Trace>>,
    lookahead: bool,
) -> io::Result<()> {
    let mut frame = [0; 1536];
    let mut lane = None;
    let mut second_request = None;
    let mut second = None;
    let mut second_credit = None;
    // At most two final reply buffers replace the former READ data and XDR copies.
    // The wire limit still applies to each reply. Never wait for a second record.
    if lookahead
        && let Some(size) = ready(stream, &mut frame)?
        && let Ok(mut spare) = shared.reader.try_lock()
    {
        if spare.is_none() {
            *spare = Lane::start(shared.fs.clone()).ok();
        }
        if spare.is_some()
            && let Some(credit) = shared.extra_record_credits(1)
        {
            second_request = shared.enter()?;
            if second_request.is_some() {
                stream.read_exact(&mut frame[..size])?;
                second_credit = credit;
                second = Some(&frame[4..size]);
                lane = Some(spare);
            }
        }
    }

    let storage = trace.map(|trace| trace.span(super::Stage::Storage));
    let state_wait = trace.map(|trace| trace.span(super::Stage::NfsStateWait));
    let mut state = shared
        .state
        .lock()
        .map_err(|_| io::Error::other("NFS state poisoned"))?;
    drop(state_wait);
    let mut state_held = trace.map(|trace| trace.span(super::Stage::NfsStateHeld));
    let fs = shared.fs.as_ref();
    // Expire before preparing either read so reaping cannot close a prepared inode.
    let serving = state.ensure_serving().and_then(|_| state.expire_if_due(fs));
    let first_reply = prepare(shape, &mut state, shared, serving);
    let second = if let Some(bytes) = second {
        let shape = Read::decode(bytes).map_err(io::Error::other)?;
        Some(prepare(shape, &mut state, shared, serving))
    } else {
        None
    };
    // Unlink, CLOSE and expiry can run while immutable bodies retain the authorized root.
    // Legacy reads keep their original state exclusion.
    let state = (!first_reply.can_release_state()
        || second
            .as_ref()
            .is_some_and(|reply| !reply.can_release_state()))
    .then_some(state);
    if state.is_none() {
        drop(state_held.take());
    }
    let body = trace.map(|trace| trace.span(super::Stage::NfsReadBody));
    let (first_reply, second_reply) = if let Some(job) = second {
        let spare = lane.as_ref().unwrap().as_ref().unwrap();
        match spare.input.as_ref().unwrap().send(job) {
            Ok(()) => {
                let first = first_reply.run(fs);
                let second = spare.output.recv().map_err(io::Error::other)?;
                (first.finish(Some(fs)), Some(second.finish(Some(fs))))
            }
            Err(error) => (
                first_reply.run(fs).finish(None),
                Some(error.0.run(fs).finish(None)),
            ),
        }
    } else {
        (first_reply.run(fs).finish(None), None)
    };
    drop(body);
    drop(state);
    drop(state_held);
    drop(lane);
    drop(second_request);
    drop(request);
    drop(storage);
    if let Some(trace) = trace {
        trace.set_status(u32::from_be_bytes(
            first_reply[COMPOUND_STATUS].try_into().unwrap(),
        ));
    }
    let sent = match second_reply {
        Some(second) => super::send_pair(stream, &first_reply, &second, trace),
        None => super::send_record(stream, &first_reply, trace),
    };
    drop(second_credit);
    sent
}

fn ready(stream: &TcpStream, frame: &mut [u8]) -> io::Result<Option<usize>> {
    nonblocking(stream, || {
        let size = match stream.peek(frame) {
            Ok(size) if size >= 4 => size,
            _ => return Ok(None),
        };
        let marker = u32::from_be_bytes(frame[..4].try_into().unwrap());
        let end = 4 + (marker & 0x7fff_ffff) as usize;
        if marker >> 31 == 1 && end <= size && Read::decode(&frame[4..end]).is_ok() {
            Ok(Some(end))
        } else {
            Ok(None)
        }
    })
}

struct Reply {
    wire: Vec<u8>,
    data: Option<ReadData>,
}
struct ReadData {
    source: ReadSource,
    size: u64,
    offset: u64,
    count: usize,
    payload: usize,
}

enum ReadSource {
    Locked(u64),
    Pinned(Option<Box<dyn ReadBody>>),
}

enum ReadResult {
    Complete(Vec<u8>),
    Failed(Reply, NfsError),
}

impl ReadResult {
    fn finish(self, retry: Option<&dyn FileSystem>) -> Vec<u8> {
        match self {
            Self::Complete(wire) => wire,
            // Both attempts released their Store leases. Retry resource pressure serially.
            Self::Failed(reply, NfsError(RESOURCE | DELAY))
                if retry.is_some() && !reply.can_release_state() =>
            {
                reply.run(retry.unwrap()).finish(None)
            }
            Self::Failed(mut reply, NfsError(status)) => {
                let payload = reply.data.unwrap().payload;
                let status = status.to_be_bytes();
                reply.wire[COMPOUND_STATUS].copy_from_slice(&status);
                reply.wire[payload - 12..payload - 8].copy_from_slice(&status);
                reply.wire.truncate(payload - 8);
                reply.wire
            }
        }
    }
}

impl Reply {
    fn can_release_state(&self) -> bool {
        self.data
            .as_ref()
            .is_none_or(|data| matches!(data.source, ReadSource::Pinned(_)))
    }

    fn run(mut self, fs: &dyn FileSystem) -> ReadResult {
        if let Some(data) = &mut self.data {
            let payload = data.payload;
            let output = &mut self.wire[payload..payload + data.count];
            let result = match &mut data.source {
                ReadSource::Locked(inode) => fs.read(*inode, data.offset, output),
                ReadSource::Pinned(_) if data.count == 0 => Ok(0),
                ReadSource::Pinned(body) => {
                    let mut cursor = Cursor::new(output);
                    match body.take() {
                        Some(body) => body
                            .copy(data.offset, data.count as u64, &mut cursor)
                            .map_err(|error| {
                                NfsError(match error {
                                    model::Error::ResourceExhausted(_) => DELAY,
                                    _ => IO,
                                })
                            })
                            .and_then(|()| {
                                if cursor.position() == data.count as u64 {
                                    Ok(data.count)
                                } else {
                                    Err(NfsError(SERVERFAULT))
                                }
                            }),
                        None => Err(NfsError(SERVERFAULT)),
                    }
                }
            };
            let n = match result {
                Ok(n) if n <= data.count && (n != 0 || data.count == 0) => n,
                Ok(_) => return ReadResult::Failed(self, NfsError(SERVERFAULT)),
                Err(error) => return ReadResult::Failed(self, error),
            };
            let eof = u32::from(data.offset.saturating_add(n as u64) >= data.size);
            self.wire.truncate(payload + n.next_multiple_of(4));
            self.wire[payload + n..].fill(0);
            self.wire[payload - 8..payload - 4].copy_from_slice(&eof.to_be_bytes());
            self.wire[payload - 4..payload].copy_from_slice(&(n as u32).to_be_bytes());
        }
        ReadResult::Complete(self.wire)
    }
}

fn prepare(read: Read<'_>, state: &mut State, shared: &Shared, serving: Result<()>) -> Reply {
    let config = &shared.config;
    let fs = shared.fs.as_ref();
    let mut opcode = 0;
    let data = (|| {
        serving?;
        opcode = 22;
        if read.tag.len() + 2112 > config.max_reply_bytes {
            return Err(NfsError(RESOURCE));
        }
        let handle = operations::decode_handle(read.handle, state, fs.export_id())?;
        let (attrs, body) = match fs.prepare_read(handle.0) {
            Some(Ok(ReadPreparation { attributes, body })) => {
                (operations::handle_attributes(handle, Ok(attributes))?, body)
            }
            None | Some(Err(NfsError(RESOURCE | DELAY))) => {
                (operations::attrs(Some(handle), fs)?, None)
            }
            Some(Err(NfsError(NOENT))) => return Err(NfsError(STALE)),
            Some(Err(error)) => return Err(error),
        };
        opcode = 25;
        if read.tag.len() + config.max_io_bytes as usize + 104 > config.max_reply_bytes {
            return Err(NfsError(RESOURCE));
        }
        let principal = read.call.principal(config.root_squash);
        operations::check_read(&attrs, state, read.state, &principal)?;
        Ok(ReadData {
            source: body.map_or(ReadSource::Locked(attrs.inode), |body| {
                ReadSource::Pinned(Some(body))
            }),
            size: attrs.size,
            offset: read.offset,
            count: attrs
                .size
                .saturating_sub(read.offset)
                .min(read.count.min(config.max_io_bytes) as u64) as usize,
            payload: 0,
        })
    })();
    let status = data.as_ref().err().map_or(OK, |e| e.0);
    let count = data
        .as_ref()
        .map_or(0, |data| data.count.next_multiple_of(4));
    let mut out = Encoder {
        bytes: Vec::with_capacity(60 + read.tag.len().next_multiple_of(4) + count),
    };
    for word in [read.call.xid, 1, 0, 0, 0, 0, status] {
        out.u32(word);
    }
    out.opaque(read.tag);
    out.u32(match opcode {
        0 => 0,
        22 => 1,
        _ => 2,
    });
    if opcode >= 22 {
        out.u32(22);
        out.u32(if opcode == 22 { status } else { OK });
    }
    if opcode == 25 {
        out.u32(25);
        out.u32(status);
    }
    let data = data.ok().map(|mut data| {
        data.payload = out.bytes.len() + 8;
        out.bytes.resize(data.payload + count, 0);
        data
    });
    Reply {
        wire: out.bytes,
        data,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc;

    fn read_call(xid: u32, uid: u32, handle: &[u8]) -> Vec<u8> {
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.opaque(b"test");
        for word in [uid, 1000, 0] {
            auth.u32(word);
        }
        let mut call = Encoder::default();
        for word in [xid, 0, 2, 100003, 4, 1, 1] {
            call.u32(word);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.opaque(&[]);
        for word in [0, 2, 22] {
            call.u32(word);
        }
        call.opaque(handle);
        call.u32(25);
        call.fixed(&[0; 16]);
        call.u64(0);
        call.u32(65536);
        call.bytes
    }

    #[test]
    fn only_a_complete_different_inode_read_by_the_same_principal_can_pass() {
        let config = super::super::Config::new(std::path::PathBuf::new());
        let original = [1; 32];
        let write = super::super::pair::shape::Write {
            xid: 1,
            principal: rpc::Principal {
                uid: 1000,
                gid: 1000,
                groups: Vec::new(),
            },
            tag: &[],
            handle: &original,
            stateid: StateId {
                sequence: 0,
                other: [0; 12],
            },
            offset: 0,
            data: &[],
            attributes: None,
        };
        let distinct = [2; 32];
        assert!(can_pass(&write, &read_call(2, 1000, &distinct), &config));
        assert!(!can_pass(&write, &read_call(2, 1000, &original), &config));
        assert!(!can_pass(&write, &read_call(2, 1001, &distinct), &config));
        assert!(!can_pass(&write, &read_call(1, 1000, &distinct), &config));
        let mut incomplete = read_call(2, 1000, &distinct);
        incomplete.pop();
        assert!(!can_pass(&write, &incomplete, &config));
    }
}
