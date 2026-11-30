//! Lock-free fast-path for pure read-only stateless NFSv4.0 metadata compounds.
use super::{
    Config, Shared, compound,
    operations::{self, Handle, OpResult},
};
use crate::{
    filesystem::{Attributes, FileSystem, Kind},
    rpc::{self, Principal},
    wire::{attributes, *},
};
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
    let reply = execute_compound(call.body, tag, count, &principal, shared, trace);
    Ok(Some(rpc::accepted(call.xid, 0, &reply)))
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

fn execute_compound(
    body: &[u8],
    tag: &[u8],
    count: u32,
    principal: &Principal,
    shared: &Shared,
    trace: Option<&Trace>,
) -> Vec<u8> {
    let mut d = Decoder::new(body);
    if d.opaque(1024).is_err() || d.u32().is_err() || d.u32().is_err() {
        return compound::response(BADXDR, tag, 0, &[]);
    }
    let fs = shared.fs.as_ref();
    let config = &shared.config;
    let lease_secs = config.lease.as_secs().max(1) as u32;
    let storage_trace = super::request_trace::enabled()
        .then(super::request_trace::current)
        .flatten();
    let _storage = storage_trace
        .as_ref()
        .map(|trace| trace.span(Stage::Storage));
    let mut current = None;
    let mut saved = None;
    let mut results = Encoder::default();
    let mut status = OK;
    let mut completed = 0;

    for _ in 0..count {
        let opcode = match d.u32() {
            Ok(n) => n,
            Err(_) => {
                status = BADXDR;
                break;
            }
        };
        let reserve = if opcode == 26 {
            config.max_io_bytes as usize + 32
        } else {
            2048
        };
        if results.bytes.len() + reserve + tag.len() + 64 > config.max_reply_bytes {
            results.u32(opcode);
            results.u32(RESOURCE);
            completed += 1;
            status = RESOURCE;
            break;
        }
        let result = execute_op(
            opcode,
            &mut d,
            &mut current,
            &mut saved,
            principal,
            fs,
            config,
            &shared.handle_secret,
            lease_secs,
        );
        let (opstatus, op_body) = match result {
            Ok(out) => (OK, out.bytes),
            Err(error) => (error.status, error.body),
        };
        let opstatus =
            if results.bytes.len() + op_body.len() + 8 + tag.len() + 64 > config.max_reply_bytes {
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
    compound::response(status, tag, completed, &results.bytes)
}

#[allow(clippy::too_many_arguments)]
fn execute_op(
    opcode: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    saved: &mut Option<Handle>,
    principal: &Principal,
    fs: &dyn FileSystem,
    config: &Config,
    secret: &[u8; 32],
    lease_secs: u32,
) -> OpResult {
    match opcode {
        3 => op_access(input, *current, principal, fs, config),
        9 => {
            let requested = input.bitmap()?;
            let attrs = operations::attrs(*current, fs)?;
            Ok(encode_attrs(
                requested, &attrs, fs, config, secret, lease_secs,
            )?)
        }
        10 => {
            let attrs = operations::attrs(*current, fs)?;
            let mut out = Encoder::default();
            out.opaque(&sign_handle(
                (attrs.inode, attrs.generation),
                secret,
                fs.export_id(),
            ));
            Ok(out)
        }
        15 => op_lookup(input, current, principal, fs),
        16 => op_lookupp(current, principal, fs),
        22 => {
            let bytes = input.opaque(128)?;
            let handle = verify_handle(bytes, secret, fs.export_id())?;
            operations::attrs(Some(handle), fs)?;
            *current = Some(handle);
            Ok(Encoder::default())
        }
        23 | 24 => {
            let root = fs.getattr(fs.root())?;
            *current = Some((root.inode, root.generation));
            Ok(Encoder::default())
        }
        26 => op_readdir(input, *current, principal, fs, config, secret, lease_secs),
        27 => op_readlink(*current, fs),
        31 => {
            if saved.is_none() {
                return Err(RESTOREFH_NO_SAVED_FH.into());
            }
            operations::attrs(*saved, fs)?;
            *current = *saved;
            Ok(Encoder::default())
        }
        32 => {
            operations::attrs(*current, fs)?;
            *saved = *current;
            Ok(Encoder::default())
        }
        _ => Err(OP_ILLEGAL.into()),
    }
}

fn op_access(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    principal: &Principal,
    fs: &dyn FileSystem,
    config: &Config,
) -> OpResult {
    let requested = input.u32()?;
    let attrs = operations::attrs(current, fs)?;
    let supported = requested & 0x2f;
    let mut granted = 0;
    if operations::access(&attrs, principal, 4).is_ok() {
        granted |= 1;
    }
    if operations::access(&attrs, principal, 1).is_ok() {
        granted |= 2 | 32;
    }
    if !config.read_only && operations::access(&attrs, principal, 2).is_ok() {
        granted |= 4 | 8;
    }
    let mut out = Encoder::default();
    out.u32(supported);
    out.u32(granted & supported);
    Ok(out)
}

fn op_lookup(
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    fs: &dyn FileSystem,
) -> OpResult {
    let name = input.string(255)?;
    component(&name)?;
    let parent = operations::directory(*current, fs, principal, 1)?;
    let inode = fs.lookup(parent.inode, &name)?;
    let child = fs.getattr(inode)?;
    *current = Some((inode, child.generation));
    Ok(Encoder::default())
}

fn op_lookupp(
    current: &mut Option<Handle>,
    principal: &Principal,
    fs: &dyn FileSystem,
) -> OpResult {
    let parent = operations::directory(*current, fs, principal, 1)?;
    if parent.inode == fs.root() {
        return Err(NOENT.into());
    }
    let inode = fs.parent(parent.inode)?;
    let child = fs.getattr(inode)?;
    *current = Some((inode, child.generation));
    Ok(Encoder::default())
}

fn op_readdir(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    principal: &Principal,
    fs: &dyn FileSystem,
    config: &Config,
    secret: &[u8; 32],
    lease_secs: u32,
) -> OpResult {
    let cookie = input.u64()?;
    let verifier: [u8; 8] = input.array()?;
    let _dircount = input.u32()?;
    let maxcount = (input.u32()? as usize).min(config.max_io_bytes as usize);
    let requested = input.bitmap()?;
    let parent = operations::directory(current, fs, principal, 5)?;
    let expected = parent.change.to_be_bytes();
    if cookie != 0 && verifier != expected {
        return Err(BAD_COOKIE.into());
    }
    if maxcount < 32 {
        return Err(TOOSMALL.into());
    }
    let page = fs.readdir(parent.inode, cookie, 128)?;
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
        let attrs = fs.getattr(entry.inode)?;
        let encoded = encode_attrs(requested, &attrs, fs, config, secret, lease_secs)?;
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

fn op_readlink(current: Option<Handle>, fs: &dyn FileSystem) -> OpResult {
    let attrs = operations::attrs(current, fs)?;
    if attrs.kind != Kind::Symlink {
        return Err(INVAL.into());
    }
    let target = fs.readlink(attrs.inode)?;
    if target.len() > 4096 {
        return Err(SERVERFAULT.into());
    }
    let mut out = Encoder::default();
    out.string(&target);
    Ok(out)
}

fn encode_attrs(
    requested: u64,
    attrs: &Attributes,
    fs: &dyn FileSystem,
    config: &Config,
    secret: &[u8; 32],
    lease_secs: u32,
) -> Result<Encoder> {
    let signed = if requested & FILEHANDLE_ATTR != 0 {
        Some(sign_handle(
            (attrs.inode, attrs.generation),
            secret,
            fs.export_id(),
        ))
    } else {
        None
    };
    let fsid = if requested & FSID_ATTR != 0 {
        fs.fsid(attrs.inode)?
    } else {
        [0; 16]
    };
    attributes::encode(
        requested,
        attrs,
        signed.as_ref().map_or(&[][..], |handle| handle.as_slice()),
        fsid,
        lease_secs,
        config.max_io_bytes,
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
mod tests {
    use super::*;
    use crate::{
        filesystem::{DirectoryPage, SetAttributes},
        server::{
            Config, Server, operations,
            pair::tests::{Fixture, support::MemoryFs},
            worker,
        },
    };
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

    fn auth_sys_call(xid: u32, uid: u32, ops: Vec<ArgOp>) -> Vec<u8> {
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
        for word in [xid, 0, 2, 100003, 4, 1, 1] {
            call.u32(word);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.fixed(&body);
        call.bytes
    }

    fn decode_reply(reply: &[u8]) -> CompoundRes {
        let mut slice = &reply[24..];
        let res = CompoundRes::unpack(&mut slice).unwrap().0;
        assert!(slice.is_empty());
        res
    }

    fn send_tcp(stream: &mut TcpStream, call: &[u8]) -> CompoundRes {
        crate::rpc::write_record(stream, call).unwrap();
        let reply = crate::rpc::read_record(stream, 1024 * 1024)
            .unwrap()
            .unwrap();
        decode_reply(&reply)
    }

    fn full_attr_mask() -> AttrRequest {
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
    fn wire_equivalence_across_all_eligible_metadata_ops_and_errors() {
        let fixture = Fixture::new(true);
        let dir = fixture
            .fs
            .create(
                1,
                "sub",
                Kind::Directory,
                &SetAttributes {
                    mode: Some(0o755),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let child = fixture
            .fs
            .create(
                dir,
                "nested",
                Kind::File,
                &SetAttributes {
                    mode: Some(0o644),
                    size: Some(42),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        fixture
            .fs
            .create(
                dir,
                "link",
                Kind::Symlink,
                &SetAttributes {
                    symlink_target: Some("nested".into()),
                    ..Default::default()
                },
                None,
            )
            .unwrap();

        let (root_fh, dir_fh, link_fh) = {
            let state = fixture.server.shared.state.lock().unwrap();
            let export = fixture.fs.export_id();
            (
                operations::handle((1, 1), &state, export),
                operations::handle((dir, 1), &state, export),
                operations::handle((child + 1, 1), &state, export),
            )
        };

        let cases = vec![
            auth_sys_call(
                1,
                0,
                vec![
                    ArgOp::Putrootfh,
                    ArgOp::Getfh,
                    ArgOp::Getattr(full_attr_mask()),
                ],
            ),
            auth_sys_call(
                2,
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Lookup("nested".into()),
                    ArgOp::Getfh,
                    ArgOp::Getattr(full_attr_mask()),
                ],
            ),
            auth_sys_call(
                3,
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Access { access: 0x3f },
                    ArgOp::Lookupp,
                    ArgOp::Getfh,
                ],
            ),
            auth_sys_call(
                4,
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Readdir {
                        cookie: 0,
                        cookieverf: 0,
                        dircount: 4096,
                        maxcount: 8192,
                        attr_request: full_attr_mask(),
                    },
                ],
            ),
            auth_sys_call(5, 1000, vec![ArgOp::Putfh(link_fh), ArgOp::Readlink]),
            auth_sys_call(
                6,
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Savefh,
                    ArgOp::Putrootfh,
                    ArgOp::Restorefh,
                    ArgOp::Getfh,
                ],
            ),
            // Error equivalence cases:
            auth_sys_call(7, 1000, vec![ArgOp::Putfh(vec![0; 32]), ArgOp::Getfh]),
            auth_sys_call(
                8,
                1000,
                vec![
                    ArgOp::Putfh(dir_fh.clone()),
                    ArgOp::Lookup("missing".into()),
                ],
            ),
            auth_sys_call(9, 1000, vec![ArgOp::Putfh(root_fh), ArgOp::Lookupp]),
            auth_sys_call(
                10,
                1000,
                vec![ArgOp::Putfh(fixture.handle.clone()), ArgOp::Readlink],
            ),
            auth_sys_call(11, 1000, vec![ArgOp::Restorefh]),
            auth_sys_call(12, 1000, vec![ArgOp::Getfh]),
            auth_sys_call(
                13,
                1000,
                vec![
                    ArgOp::Putfh(dir_fh),
                    ArgOp::Readdir {
                        cookie: 1,
                        cookieverf: 9,
                        dircount: 4096,
                        maxcount: 8192,
                        attr_request: AttrRequest::empty(),
                    },
                ],
            ),
        ];

        for call in cases {
            let fast = try_serve(&call, &fixture.server.shared, None)
                .unwrap()
                .expect("eligible metadata compound must hit fast-path");
            let std = worker::dispatch(&call, &fixture.server.shared, true);
            assert_eq!(fast, std);
        }
    }

    #[test]
    fn falls_back_on_non_eligible_ops_pause_grace_fenced_and_malformed() {
        let fixture = Fixture::new(true);

        // Non-eligible ops:
        let non_eligible = vec![
            auth_sys_call(1, 0, vec![]),
            auth_sys_call(
                2,
                0,
                vec![
                    ArgOp::Putrootfh,
                    ArgOp::Open {
                        seqid: 1,
                        share_access: 1,
                        share_deny: 0,
                        owner: OpenOwner4 {
                            clientid: 1,
                            owner: b"o".to_vec(),
                        },
                        openhow: OpenFlag4::NoCreate,
                        claim: OpenClaim4::Null("file".into()),
                    },
                ],
            ),
            auth_sys_call(
                3,
                0,
                vec![
                    ArgOp::Putfh(fixture.handle.clone()),
                    ArgOp::Getattr(AttrRequest::empty()),
                    ArgOp::Read {
                        stateid: [0; 16],
                        offset: 0,
                        count: 16,
                    },
                ],
            ),
            auth_sys_call(
                4,
                0,
                vec![
                    ArgOp::Putfh(fixture.handle.clone()),
                    ArgOp::Write {
                        stateid: [0; 16],
                        offset: 0,
                        stable: 2,
                        data: b"x".to_vec(),
                    },
                ],
            ),
            auth_sys_call(5, 0, vec![ArgOp::Renew { clientid: 1 }]),
            auth_sys_call(6, 0, vec![ArgOp::Illegal]),
        ];
        for call in non_eligible {
            assert!(
                try_serve(&call, &fixture.server.shared, None)
                    .unwrap()
                    .is_none()
            );
        }

        // Trailing garbage and wrong minor version fall back safely:
        let valid = auth_sys_call(7, 0, vec![ArgOp::Putrootfh, ArgOp::Getfh]);
        let mut trailing = valid.clone();
        trailing.extend_from_slice(&0u32.to_be_bytes());
        assert!(
            try_serve(&trailing, &fixture.server.shared, None)
                .unwrap()
                .is_none()
        );

        // Guard flags: paused, fenced, and grace active all fall back to standard path.
        assert!(
            try_serve(&valid, &fixture.server.shared, None)
                .unwrap()
                .is_some()
        );

        fixture.server.shared.admission.lock().unwrap().paused = true;
        assert!(
            try_serve(&valid, &fixture.server.shared, None)
                .unwrap()
                .is_none()
        );
        fixture.server.shared.admission.lock().unwrap().paused = false;

        fixture.server.shared.fenced.store(true, Ordering::Release);
        assert!(
            try_serve(&valid, &fixture.server.shared, None)
                .unwrap()
                .is_none()
        );
        fixture.server.shared.fenced.store(false, Ordering::Release);

        fixture
            .server
            .shared
            .grace_cleared
            .store(false, Ordering::Release);
        assert!(
            try_serve(&valid, &fixture.server.shared, None)
                .unwrap()
                .is_none()
        );
        // Standard path syncs grace_cleared once grace is over.
        let _ = worker::dispatch(&valid, &fixture.server.shared, true);
        assert!(
            try_serve(&valid, &fixture.server.shared, None)
                .unwrap()
                .is_some()
        );
    }

    struct ConcurrentBarrierFs {
        inner: MemoryFs,
        rendezvous_enabled: AtomicBool,
        inflight: AtomicUsize,
        peak_inflight: AtomicUsize,
        rendezvous: (Mutex<usize>, Condvar),
        gate_entered: AtomicBool,
        gate_release: (Mutex<bool>, Condvar),
        gate_active: AtomicBool,
    }

    impl ConcurrentBarrierFs {
        fn new() -> Self {
            Self {
                inner: MemoryFs::new(),
                rendezvous_enabled: AtomicBool::new(false),
                inflight: AtomicUsize::new(0),
                peak_inflight: AtomicUsize::new(0),
                rendezvous: (Mutex::new(0), Condvar::new()),
                gate_entered: AtomicBool::new(false),
                gate_release: (Mutex::new(false), Condvar::new()),
                gate_active: AtomicBool::new(false),
            }
        }
    }

    impl FileSystem for ConcurrentBarrierFs {
        fn export_id(&self) -> [u8; 16] {
            self.inner.export_id()
        }
        fn root(&self) -> u64 {
            self.inner.root()
        }
        fn getattr(&self, inode: u64) -> Result<Attributes> {
            let active = self.inflight.fetch_add(1, Ordering::AcqRel) + 1;
            self.peak_inflight.fetch_max(active, Ordering::AcqRel);
            if self.rendezvous_enabled.load(Ordering::Acquire) {
                let mut count = self.rendezvous.0.lock().unwrap();
                *count += 1;
                if *count >= 4 {
                    self.rendezvous.1.notify_all();
                } else {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while *count < 4 {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        let (next, _) = self.rendezvous.1.wait_timeout(count, remaining).unwrap();
                        count = next;
                    }
                }
            }
            if self.gate_active.load(Ordering::Acquire) && inode != 1 {
                self.gate_entered.store(true, Ordering::Release);
                let mut released = self.gate_release.0.lock().unwrap();
                while !*released {
                    released = self.gate_release.1.wait(released).unwrap();
                }
            }
            let res = self.inner.getattr(inode);
            self.inflight.fetch_sub(1, Ordering::AcqRel);
            res
        }
        fn lookup(&self, directory: u64, name: &str) -> Result<u64> {
            self.inner.lookup(directory, name)
        }
        fn parent(&self, inode: u64) -> Result<u64> {
            self.inner.parent(inode)
        }
        fn readdir(
            &self,
            directory: u64,
            after_cookie: u64,
            limit: usize,
        ) -> Result<DirectoryPage> {
            self.inner.readdir(directory, after_cookie, limit)
        }
        fn create(
            &self,
            directory: u64,
            name: &str,
            kind: Kind,
            attributes: &SetAttributes,
            exclusive_verifier: Option<[u8; 8]>,
        ) -> Result<u64> {
            self.inner
                .create(directory, name, kind, attributes, exclusive_verifier)
        }
        fn remove(&self, directory: u64, name: &str) -> Result<()> {
            self.inner.remove(directory, name)
        }
        fn rename(&self, src_dir: u64, src: &str, dst_dir: u64, dst: &str) -> Result<()> {
            self.inner.rename(src_dir, src, dst_dir, dst)
        }
        fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
            self.inner.read(inode, offset, output)
        }
        fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
            self.inner.write(inode, offset, input)
        }
        fn setattr(&self, inode: u64, attributes: &SetAttributes) -> Result<()> {
            self.inner.setattr(inode, attributes)
        }
        fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
            self.inner.commit(inode, offset, count)
        }
        fn readlink(&self, inode: u64) -> Result<String> {
            self.inner.readlink(inode)
        }
        fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()> {
            self.inner.link(inode, directory, name)
        }
        fn open(&self, inode: u64) -> Result<()> {
            self.inner.open(inode)
        }
        fn close(&self, inode: u64) -> Result<()> {
            self.inner.close(inode)
        }
    }

    #[test]
    fn concurrent_metadata_executes_without_replays_or_state_locks_and_respects_pause() {
        let dir = tempfile::tempdir().unwrap();
        let fs = Arc::new(ConcurrentBarrierFs::new());
        let file = fs
            .create(
                1,
                "alpha",
                Kind::File,
                &SetAttributes {
                    mode: Some(0o644),
                    size: Some(123),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        let mut config = Config::new(dir.path().join("state"));
        config.allowed_peers = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let server = Server::bind("127.0.0.1:0", fs.clone(), config)
            .unwrap()
            .start()
            .unwrap();
        let addr = server.local_addr();

        // 1) Hold BOTH replays.exclusive() AND state.lock() while 4 TCP clients run concurrent
        //    metadata compounds and rendezvous inside FileSystem::getattr().
        fs.rendezvous_enabled.store(true, Ordering::Release);
        let _replays_guard = server.shared.replays.exclusive().unwrap();
        let _state_guard = server.shared.state.lock().unwrap();

        let mut clients = Vec::new();
        for i in 0..4u32 {
            clients.push(thread::spawn(move || {
                let mut stream = TcpStream::connect(addr).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let call = auth_sys_call(
                    100 + i,
                    0,
                    vec![
                        ArgOp::Putrootfh,
                        ArgOp::Lookup("alpha".into()),
                        ArgOp::Getfh,
                        ArgOp::Access { access: 0x2f },
                        ArgOp::Getattr(AttrRequest {
                            words: vec![1 << 4],
                        }),
                    ],
                );
                let res = send_tcp(&mut stream, &call);
                assert_eq!(res.status, OK);
                assert!(matches!(
                    res.results[4].data,
                    ResOpData::Getattr(ref attrs) if attrs.size == Some(123)
                ));
            }));
        }
        for client in clients {
            client.join().unwrap();
        }
        assert!(fs.peak_inflight.load(Ordering::Acquire) >= 4);
        drop(_state_guard);
        drop(_replays_guard);
        fs.rendezvous_enabled.store(false, Ordering::Release);

        // 2) Metadata fast-path does not pollute replay log and respects freeze/pause draining.
        let fh = {
            let state = server.shared.state.lock().unwrap();
            operations::handle((file, 1), &state, fs.export_id())
        };
        fs.gate_active.store(true, Ordering::Release);
        let slow_call = auth_sys_call(
            200,
            0,
            vec![
                ArgOp::Putfh(fh.clone()),
                ArgOp::Getattr(AttrRequest::empty()),
            ],
        );
        let slow_client = thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            send_tcp(&mut stream, &slow_call)
        });
        while !fs.gate_entered.load(Ordering::Acquire) {
            thread::yield_now();
        }
        assert_eq!(
            server.freeze(Duration::from_millis(15)).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(server.is_paused());

        // New metadata RPC arriving while paused must get NFS4ERR_DELAY.
        let mut paused_client = TcpStream::connect(addr).unwrap();
        let paused_res = send_tcp(
            &mut paused_client,
            &auth_sys_call(
                201,
                0,
                vec![
                    ArgOp::Putfh(fh.clone()),
                    ArgOp::Getattr(AttrRequest::empty()),
                ],
            ),
        );
        assert_eq!(paused_res.status, DELAY);

        // Release in-flight metadata RPC; freeze must then succeed with zero metadata replay entries.
        *fs.gate_release.0.lock().unwrap() = true;
        fs.gate_release.1.notify_all();
        assert_eq!(slow_client.join().unwrap().status, OK);
        fs.gate_active.store(false, Ordering::Release);

        let token = server.freeze(Duration::from_secs(2)).unwrap();
        server
            .shared
            .replays
            .snapshot(|replays| {
                assert!(replays.entries().is_empty());
                Ok(())
            })
            .unwrap();
        assert!(server.export_handoff(&token).is_ok());

        server.resume().unwrap();
        let resumed_res = send_tcp(
            &mut paused_client,
            &auth_sys_call(
                202,
                0,
                vec![ArgOp::Putfh(fh), ArgOp::Getattr(AttrRequest::empty())],
            ),
        );
        assert_eq!(resumed_res.status, OK);
        server.shutdown().unwrap();
    }
}
