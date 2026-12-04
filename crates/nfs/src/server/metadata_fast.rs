//! Lock-free fast-path for pure read-only stateless NFSv4.0 metadata compounds.
use super::{
    Config, Shared, compound,
    operations::{self, Handle, OpResult},
};
use crate::{
    filesystem::FileSystem,
    rpc::{self, Principal},
    wire::{attributes, *},
};
use contracts::files::{FileAttributes, FileKind};
use model::io::trace::{Stage, Trace};
use std::{io, sync::atomic::Ordering};

const FSID_ATTR: u64 = 1 << 8;
const FILEHANDLE_ATTR: u64 = 1 << 19;
const RESTOREFH_NO_SAVED_FH: u32 = 10030;

/// Execute eligible read-only stateless metadata compounds without acquiring `replays.exclusive()`
/// or holding `state.lock()` across filesystem I/O. Returns `Ok(None)` to fall back safely.
pub(super) fn try_serve(
    bytes: &[u8],
    shared: &Shared,
    trace: Option<&Trace>,
) -> io::Result<Option<Vec<u8>>> {
    if shared.admission.is_paused()
        || shared.fenced.load(Ordering::Acquire)
        || !shared.grace_cleared.load(Ordering::Acquire)
    {
        return Ok(None);
    }
    let Ok(call) = rpc::decode_borrowed(bytes) else {
        return Ok(None);
    };
    if call.procedure != 1 {
        return Ok(None);
    }
    let Some((tag, count)) = validate_compound(call.body) else {
        return Ok(None);
    };
    let principal = call.principal(shared.config.root_squash);
    let reply = execute_compound(
        CompoundRequest {
            body: call.body,
            tag,
            count,
            principal: &principal,
        },
        shared,
        trace,
    );
    Ok(Some(rpc::accepted(call.xid, 0, &reply)))
}

struct CompoundRequest<'a> {
    body: &'a [u8],
    tag: &'a [u8],
    count: u32,
    principal: &'a Principal,
}

#[derive(Default)]
struct CompoundHandles {
    current: Option<Handle>,
    saved: Option<Handle>,
}

struct MetadataContext<'a> {
    principal: &'a Principal,
    fs: &'a dyn FileSystem,
    config: &'a Config,
    secret: &'a [u8; 32],
    lease_secs: u32,
    handles: CompoundHandles,
}

impl<'a> MetadataContext<'a> {
    fn new(principal: &'a Principal, shared: &'a Shared) -> Self {
        Self {
            principal,
            fs: shared.fs.as_ref(),
            config: &shared.config,
            secret: &shared.handle_secret,
            lease_secs: shared.config.lease.as_secs().max(1) as u32,
            handles: CompoundHandles::default(),
        }
    }

    fn sign_handle(&self, handle: Handle) -> [u8; 32] {
        sign_handle(handle, self.secret, self.fs.export_id())
    }

    fn verify_handle(&self, bytes: &[u8]) -> Result<Handle> {
        verify_handle(bytes, self.secret, self.fs.export_id())
    }
}

fn validate_compound(body: &[u8]) -> Option<(&[u8], u32)> {
    let mut d = Decoder::new(body);
    let tag = d.opaque(1024).ok()?;
    if d.u32().ok()? != 0 {
        return None;
    }
    let count = d.u32().ok()?;
    if count == 0 || count > 64 {
        return None;
    }
    for _ in 0..count {
        let opcode = d.u32().ok()?;
        if !skip_eligible_op(opcode, &mut d) {
            return None;
        }
    }
    d.finish().ok()?;
    Some((tag, count))
}

fn skip_eligible_op(opcode: u32, d: &mut Decoder<'_>) -> bool {
    match opcode {
        3 => d.u32().is_ok(),
        9 => d.bitmap().is_ok(),
        10 | 16 | 23 | 24 | 27 | 31 | 32 => true,
        15 => d
            .opaque(255)
            .ok()
            .is_some_and(|name| std::str::from_utf8(name).is_ok()),
        22 => d.opaque(128).is_ok(),
        26 => {
            d.u64().is_ok()
                && d.array::<8>().is_ok()
                && d.u32().is_ok()
                && d.u32().is_ok()
                && d.bitmap().is_ok()
        }
        _ => false,
    }
}

fn execute_compound(req: CompoundRequest<'_>, shared: &Shared, trace: Option<&Trace>) -> Vec<u8> {
    let mut d = Decoder::new(req.body);
    if d.opaque(1024).is_err() || d.u32().is_err() || d.u32().is_err() {
        return compound::response(BADXDR, req.tag, 0, &[]);
    }
    let storage_trace = super::request_trace::enabled()
        .then(super::request_trace::current)
        .flatten();
    let _storage = storage_trace
        .as_ref()
        .map(|trace| trace.span(Stage::Storage));
    let mut ctx = MetadataContext::new(req.principal, shared);
    let mut results = Encoder::default();
    let mut status = OK;
    let mut completed = 0;

    for _ in 0..req.count {
        let opcode = match d.u32() {
            Ok(n) => n,
            Err(_) => {
                status = BADXDR;
                break;
            }
        };
        let reserve = if opcode == 26 {
            ctx.config.max_io_bytes as usize + 32
        } else {
            2048
        };
        if results.bytes.len() + reserve + req.tag.len() + 64 > ctx.config.max_reply_bytes {
            results.u32(opcode);
            results.u32(RESOURCE);
            completed += 1;
            status = RESOURCE;
            break;
        }
        let result = execute_op(opcode, &mut d, &mut ctx);
        let (opstatus, op_body) = match result {
            Ok(out) => (OK, out.bytes),
            Err(error) => (error.status, error.body),
        };
        let opstatus = if results.bytes.len() + op_body.len() + 8 + req.tag.len() + 64
            > ctx.config.max_reply_bytes
        {
            RESOURCE
        } else {
            opstatus
        };
        results.u32(opcode);
        results.u32(opstatus);
        if opstatus != RESOURCE {
            results.fixed(&op_body);
        }
        completed += 1;
        status = opstatus;
        if status != OK {
            break;
        }
    }
    if status == OK && d.finish().is_err() {
        status = BADXDR;
    }
    if let Some(trace) = trace {
        trace.set_status(status);
    }
    compound::response(status, req.tag, completed, &results.bytes)
}

fn execute_op(opcode: u32, input: &mut Decoder<'_>, ctx: &mut MetadataContext<'_>) -> OpResult {
    match opcode {
        3 => op_access(input, ctx),
        9 => {
            let requested = input.bitmap()?;
            let attrs = operations::attrs(ctx.handles.current, ctx.fs)?;
            Ok(encode_attrs(requested, &attrs, ctx)?)
        }
        10 => {
            let attrs = operations::attrs(ctx.handles.current, ctx.fs)?;
            let mut out = Encoder::default();
            out.opaque(&ctx.sign_handle((attrs.inode, attrs.generation)));
            Ok(out)
        }
        15 => op_lookup(input, ctx),
        16 => op_lookupp(ctx),
        22 => {
            let bytes = input.opaque(128)?;
            let handle = ctx.verify_handle(bytes)?;
            operations::attrs(Some(handle), ctx.fs)?;
            ctx.handles.current = Some(handle);
            Ok(Encoder::default())
        }
        23 | 24 => {
            let root = ctx.fs.getattr(ctx.fs.root())?;
            ctx.handles.current = Some((root.inode, root.generation));
            Ok(Encoder::default())
        }
        26 => op_readdir(input, ctx),
        27 => op_readlink(ctx),
        31 => {
            if ctx.handles.saved.is_none() {
                return Err(RESTOREFH_NO_SAVED_FH.into());
            }
            operations::attrs(ctx.handles.saved, ctx.fs)?;
            ctx.handles.current = ctx.handles.saved;
            Ok(Encoder::default())
        }
        32 => {
            operations::attrs(ctx.handles.current, ctx.fs)?;
            ctx.handles.saved = ctx.handles.current;
            Ok(Encoder::default())
        }
        _ => Err(OP_ILLEGAL.into()),
    }
}

fn op_access(input: &mut Decoder<'_>, ctx: &MetadataContext<'_>) -> OpResult {
    let requested = input.u32()?;
    let attrs = operations::attrs(ctx.handles.current, ctx.fs)?;
    let supported = requested & 0x2f;
    let mut granted = 0;
    if operations::access(&attrs, ctx.principal, 4).is_ok() {
        granted |= 1;
    }
    if operations::access(&attrs, ctx.principal, 1).is_ok() {
        granted |= 2 | 32;
    }
    if !ctx.config.read_only && operations::access(&attrs, ctx.principal, 2).is_ok() {
        granted |= 4 | 8;
    }
    let mut out = Encoder::default();
    out.u32(supported);
    out.u32(granted & supported);
    Ok(out)
}

fn op_lookup(input: &mut Decoder<'_>, ctx: &mut MetadataContext<'_>) -> OpResult {
    let name = input.string(255)?;
    component(&name)?;
    let parent = operations::directory(ctx.handles.current, ctx.fs, ctx.principal, 1)?;
    let inode = ctx.fs.lookup(parent.inode, &name)?;
    let child = ctx.fs.getattr(inode)?;
    ctx.handles.current = Some((inode, child.generation));
    Ok(Encoder::default())
}

fn op_lookupp(ctx: &mut MetadataContext<'_>) -> OpResult {
    let parent = operations::directory(ctx.handles.current, ctx.fs, ctx.principal, 1)?;
    if parent.inode == ctx.fs.root() {
        return Err(NOENT.into());
    }
    let inode = ctx.fs.parent(parent.inode)?;
    let child = ctx.fs.getattr(inode)?;
    ctx.handles.current = Some((inode, child.generation));
    Ok(Encoder::default())
}

fn op_readdir(input: &mut Decoder<'_>, ctx: &MetadataContext<'_>) -> OpResult {
    let cookie = input.u64()?;
    let verifier: [u8; 8] = input.array()?;
    let _dircount = input.u32()?;
    let maxcount = (input.u32()? as usize).min(ctx.config.max_io_bytes as usize);
    let requested = input.bitmap()?;
    let parent = operations::directory(ctx.handles.current, ctx.fs, ctx.principal, 5)?;
    let expected = parent.change.to_be_bytes();
    if cookie != 0 && verifier != expected {
        return Err(BAD_COOKIE.into());
    }
    if maxcount < 32 {
        return Err(TOOSMALL.into());
    }
    let page = ctx.fs.readdir(parent.inode, cookie, 128)?;
    if page.entries.len() > 128 {
        return Err(SERVERFAULT.into());
    }
    let mut out = Encoder::default();
    out.fixed(&expected);
    let mut previous = cookie;
    let mut complete = page.eof;
    for entry in page.entries {
        if entry.cookie <= previous {
            return Err(SERVERFAULT.into());
        }
        component(&entry.name)?;
        previous = entry.cookie;
        let attrs = ctx.fs.getattr(entry.inode)?;
        let encoded = encode_attrs(requested, &attrs, ctx)?;
        let mut item = Encoder::default();
        item.bool(true);
        item.u64(entry.cookie);
        item.string(&entry.name);
        item.fixed(&encoded.bytes);
        if out.bytes.len() + item.bytes.len() + 8 > maxcount {
            if out.bytes.len() == 8 {
                return Err(TOOSMALL.into());
            }
            complete = false;
            break;
        }
        out.fixed(&item.bytes);
    }
    out.bool(false);
    out.bool(complete);
    Ok(out)
}

fn op_readlink(ctx: &MetadataContext<'_>) -> OpResult {
    let attrs = operations::attrs(ctx.handles.current, ctx.fs)?;
    if attrs.kind != FileKind::Symlink {
        return Err(INVAL.into());
    }
    let target = ctx.fs.readlink(attrs.inode)?;
    if target.len() > 4096 {
        return Err(SERVERFAULT.into());
    }
    let mut out = Encoder::default();
    out.string(&target);
    Ok(out)
}

fn encode_attrs(
    requested: u64,
    attrs: &FileAttributes,
    ctx: &MetadataContext<'_>,
) -> Result<Encoder> {
    let signed = if requested & FILEHANDLE_ATTR != 0 {
        Some(ctx.sign_handle((attrs.inode, attrs.generation)))
    } else {
        None
    };
    let fsid = if requested & FSID_ATTR != 0 {
        ctx.fs.fsid(attrs.inode)?
    } else {
        [0; 16]
    };
    attributes::encode(
        requested,
        attrs,
        signed.as_ref().map_or(&[][..], |handle| handle.as_slice()),
        fsid,
        ctx.lease_secs,
        ctx.config.max_io_bytes,
    )
}

fn handle_digest(inode: u64, generation: u64, secret: &[u8; 32], export: [u8; 16]) -> [u8; 16] {
    let mut input = [0u8; 32];
    input[..16].copy_from_slice(&export);
    input[16..24].copy_from_slice(&inode.to_be_bytes());
    input[24..32].copy_from_slice(&generation.to_be_bytes());
    let hash = blake3::keyed_hash(secret, &input);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&hash.as_bytes()[..16]);
    tag
}

fn sign_handle(current: Handle, secret: &[u8; 32], export: [u8; 16]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..8].copy_from_slice(&current.0.to_be_bytes());
    out[8..16].copy_from_slice(&current.1.to_be_bytes());
    out[16..32].copy_from_slice(&handle_digest(current.0, current.1, secret, export));
    out
}

fn verify_handle(bytes: &[u8], secret: &[u8; 32], export: [u8; 16]) -> Result<Handle> {
    if bytes.len() != 32 {
        return Err(NfsError(BADHANDLE));
    }
    let mut d = Decoder::new(bytes);
    let inode = d.u64()?;
    let generation = d.u64()?;
    let expected = handle_digest(inode, generation, secret, export);
    let mismatch = expected
        .iter()
        .zip(&bytes[16..32])
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if mismatch != 0 {
        return Err(NfsError(BADHANDLE));
    }
    Ok((inode, generation))
}

#[cfg(test)]
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::server::{
        Config, Server, operations,
        pair::tests::{
            Fixture,
            support::{MemoryFs, WriteGate},
        },
        worker,
    };
    use contracts::files::FileSetAttributes;
    use nfs_v4::{
        ArgOp, AttrRequest, CompoundArgs, CompoundRes, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData,
    };
    use onc_xdr::{Pack, Unpack};
    use std::{
        net::{IpAddr, Ipv4Addr, TcpStream},
        sync::{
            Arc, Condvar, Mutex,
            atomic::{AtomicBool, AtomicUsize},
        },
        thread,
        time::{Duration, Instant},
    };

    fn auth_call(xid: u32, uid: u32, ops: Vec<ArgOp>) -> Vec<u8> {
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.opaque(b"client");
        auth.u32(uid);
        auth.u32(1000);
        auth.u32(1);
        auth.u32(1000);
        let mut body = Vec::new();
        CompoundArgs {
            tag: "meta-fast".into(),
            minorversion: 0,
            ops,
        }
        .pack(&mut body)
        .unwrap();
        let mut call = Encoder::default();
        for w in [xid, 0, 2, 100003, 4, 1, 1] {
            call.u32(w);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.fixed(&body);
        call.bytes
    }
    fn send_tcp(stream: &mut TcpStream, call: &[u8]) -> CompoundRes {
        crate::rpc::write_record(stream, call).unwrap();
        let rep = crate::rpc::read_record(stream, 1024 * 1024)
            .unwrap()
            .unwrap();
        let mut s = &rep[24..];
        let res = CompoundRes::unpack(&mut s).unwrap().0;
        assert!(s.is_empty());
        res
    }
    fn full_attrs() -> AttrRequest {
        AttrRequest {
            words: vec![
                (1 << 0)
                    | (1 << 1)
                    | (1 << 3)
                    | (1 << 4)
                    | (1 << 8)
                    | (1 << 10)
                    | (1 << 19)
                    | (1 << 20),
                (1 << (33 - 32))
                    | (1 << (35 - 32))
                    | (1 << (36 - 32))
                    | (1 << (37 - 32))
                    | (1 << (52 - 32))
                    | (1 << (53 - 32)),
            ],
        }
    }

    #[test]
    fn wire_equivalence_and_fallbacks_across_metadata_ops_and_guards() {
        let fx = Fixture::new(true);
        let dir = fx
            .fs
            .create(
                1,
                "sub",
                FileKind::Directory,
                &FileSetAttributes {
                    mode: Some(0o755),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let child = fx
            .fs
            .create(
                dir,
                "nested",
                FileKind::File,
                &FileSetAttributes {
                    mode: Some(0o644),
                    size: Some(42),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        fx.fs
            .create(
                dir,
                "link",
                FileKind::Symlink,
                &FileSetAttributes {
                    symlink_target: Some("nested".into()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let (root_fh, dir_fh, link_fh) = {
            let st = fx.server.shared.state.lock();
            let ex = fx.fs.export_id();
            (
                operations::handle((1, 1), &st, ex),
                operations::handle((dir, 1), &st, ex),
                operations::handle((child + 1, 1), &st, ex),
            )
        };
        let rd = |cookie, cookieverf, attr_request| ArgOp::Readdir {
            cookie,
            cookieverf,
            dircount: 4096,
            maxcount: 8192,
            attr_request,
        };
        for (i, (uid, ops)) in [
            (
                0,
                vec![ArgOp::Putrootfh, ArgOp::Getfh, ArgOp::Getattr(full_attrs())],
            ),
            (
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Lookup("nested".into()),
                    ArgOp::Getfh,
                    ArgOp::Getattr(full_attrs()),
                ],
            ),
            (
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Access { access: 0x3f },
                    ArgOp::Lookupp,
                    ArgOp::Getfh,
                ],
            ),
            (
                1000,
                vec![ArgOp::Putfh(dir_fh.clone()), rd(0, 0, full_attrs())],
            ),
            (1000, vec![ArgOp::Putfh(link_fh), ArgOp::Readlink]),
            (
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Savefh,
                    ArgOp::Putrootfh,
                    ArgOp::Restorefh,
                    ArgOp::Getfh,
                ],
            ),
            (1000, vec![ArgOp::Putfh(vec![0; 32]), ArgOp::Getfh]),
            (
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Lookup("missing".into()),
                ],
            ),
            (1000, vec![ArgOp::Putfh(root_fh), ArgOp::Lookupp]),
            (1000, vec![ArgOp::Putfh(fx.handle.clone()), ArgOp::Readlink]),
            (1000, vec![ArgOp::Restorefh]),
            (1000, vec![ArgOp::Getfh]),
            (
                1000,
                vec![ArgOp::Putfh(dir_fh), rd(1, 9, AttrRequest::empty())],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let call = auth_call(i as u32 + 1, uid, ops);
            let fast = try_serve(&call, &fx.server.shared, None)
                .unwrap()
                .expect("fast-path");
            assert_eq!(fast, worker::dispatch(&call, &fx.server.shared, true));
        }

        // Non-eligible ops, trailing bytes, paused, fenced, and grace active all fall back.
        let open = ArgOp::Open {
            seqid: 1,
            share_access: 1,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: 1,
                owner: b"o".to_vec(),
            },
            openhow: OpenFlag4::NoCreate,
            claim: OpenClaim4::Null("file".into()),
        };
        let sh = &fx.server.shared;
        for (i, ops) in [
            vec![],
            vec![ArgOp::Putrootfh, open],
            vec![
                ArgOp::Putfh(fx.handle.clone()),
                ArgOp::Getattr(AttrRequest::empty()),
                ArgOp::Read {
                    stateid: [0; 16],
                    offset: 0,
                    count: 16,
                },
            ],
            vec![
                ArgOp::Putfh(fx.handle.clone()),
                ArgOp::Write {
                    stateid: [0; 16],
                    offset: 0,
                    stable: 2,
                    data: b"x".to_vec(),
                },
            ],
            vec![ArgOp::Renew { clientid: 1 }],
            vec![ArgOp::Illegal],
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                try_serve(&auth_call(i as u32 + 20, 0, ops), sh, None)
                    .unwrap()
                    .is_none()
            );
        }
        let valid = auth_call(30, 0, vec![ArgOp::Putrootfh, ArgOp::Getfh]);
        let mut trailing = valid.clone();
        trailing.extend_from_slice(&0u32.to_be_bytes());
        assert!(
            try_serve(&trailing, sh, None).unwrap().is_none()
                && try_serve(&valid, sh, None).unwrap().is_some()
        );

        sh.admission.lock().unwrap().paused = true;
        assert!(try_serve(&valid, sh, None).unwrap().is_none());
        sh.admission.lock().unwrap().paused = false;

        sh.fenced.store(true, Ordering::Release);
        assert!(try_serve(&valid, sh, None).unwrap().is_none());
        sh.fenced.store(false, Ordering::Release);

        sh.grace_cleared.store(false, Ordering::Release);
        assert!(try_serve(&valid, sh, None).unwrap().is_none());
        let _ = worker::dispatch(&valid, sh, true);
        assert!(try_serve(&valid, sh, None).unwrap().is_some());
    }

    #[test]
    fn concurrent_metadata_executes_without_replays_or_state_locks_and_respects_pause() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Arc::new(MemoryFs::new());
        let file = fs
            .create(
                1,
                "alpha",
                FileKind::File,
                &FileSetAttributes {
                    mode: Some(0o644),
                    size: Some(123),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let mut cfg = Config::new(dir.path().join("state"));
        cfg.allowed_peers = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let srv = Server::bind("127.0.0.1:0", fs.clone(), cfg)
            .unwrap()
            .start()
            .unwrap();
        let addr = srv.local_addr();

        // 1. Hold both replays.exclusive() and state.lock() while 4 TCP clients rendezvous in getattr.
        let (inflight, peak, rv) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new((Mutex::new(0usize), Condvar::new())),
        );
        let (i2, p2, r2) = (inflight.clone(), peak.clone(), rv.clone());
        *fs.getattr_hook.lock().unwrap() = Some(Arc::new(move |_| {
            let cur = i2.fetch_add(1, Ordering::AcqRel) + 1;
            p2.fetch_max(cur, Ordering::AcqRel);
            let mut cnt = r2.0.lock().unwrap();
            *cnt += 1;
            if *cnt >= 4 {
                r2.1.notify_all();
            } else {
                let dl = Instant::now() + Duration::from_secs(2);
                while *cnt < 4 {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    cnt = r2.1.wait_timeout(cnt, rem).unwrap().0;
                }
            }
            i2.fetch_sub(1, Ordering::AcqRel);
        }));
        let _rg = srv.shared.replays.exclusive().unwrap();
        let _sg = srv.shared.state.lock();
        let hs: Vec<_> = (0..4u32).map(|i| thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let res = send_tcp(&mut s, &auth_call(100 + i, 0, vec![
                ArgOp::Putrootfh, ArgOp::Lookup("alpha".into()), ArgOp::Getfh,
                ArgOp::Access { access: 0x2f }, ArgOp::Getattr(AttrRequest { words: vec![1 << 4] }),
            ]));
            assert!(res.status == OK && matches!(res.results[4].data, ResOpData::Getattr(ref a) if a.size == Some(123)));
        })).collect();
        for h in hs {
            h.join().unwrap();
        }
        assert!(peak.load(Ordering::Acquire) >= 4);
        drop((_sg, _rg));

        // 2. Metadata fast-path does not pollute replay log and respects freeze/pause draining.
        let fh = operations::handle((file, 1), &srv.shared.state.lock(), fs.export_id());
        let gate = Arc::new(WriteGate::default());
        let active = Arc::new(AtomicBool::new(true));
        let (g2, a2) = (gate.clone(), active.clone());
        *fs.getattr_hook.lock().unwrap() = Some(Arc::new(move |inode| {
            if a2.load(Ordering::Acquire) && inode != 1 {
                g2.wait();
            }
        }));
        let slow_call = auth_call(
            200,
            0,
            vec![
                ArgOp::Putfh(fh.clone()),
                ArgOp::Getattr(AttrRequest::empty()),
            ],
        );
        let slow = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            send_tcp(&mut s, &slow_call)
        });
        assert!(gate.wait_entered());
        assert_eq!(
            srv.freeze(Duration::from_millis(15)).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(srv.is_paused());

        let mut pc = TcpStream::connect(addr).unwrap();
        assert_eq!(
            send_tcp(
                &mut pc,
                &auth_call(
                    201,
                    0,
                    vec![
                        ArgOp::Putfh(fh.clone()),
                        ArgOp::Getattr(AttrRequest::empty())
                    ]
                )
            )
            .status,
            DELAY
        );
        gate.release();
        assert_eq!(slow.join().unwrap().status, OK);
        active.store(false, Ordering::Release);

        let tok = srv.freeze(Duration::from_secs(2)).unwrap();
        srv.shared
            .replays
            .snapshot(|r| {
                assert!(r.entries().is_empty());
                Ok(())
            })
            .unwrap();
        assert!(srv.export_handoff(&tok).is_ok());
        srv.resume().unwrap();
        assert_eq!(
            send_tcp(
                &mut pc,
                &auth_call(
                    202,
                    0,
                    vec![ArgOp::Putfh(fh), ArgOp::Getattr(AttrRequest::empty())]
                )
            )
            .status,
            OK
        );
        srv.shutdown().unwrap();
    }
}
