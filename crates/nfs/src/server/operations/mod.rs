pub(super) mod getattr;
mod locks;
mod opens;

use super::Config;
use crate::{
    filesystem::{Attributes, FileSystem, Kind, SetAttributes},
    rpc::Principal,
    state::{Cached, OwnerKey, State},
    wire::{attributes, *},
};

pub(super) type Handle = (u64, u64);
pub(super) struct Failure {
    pub status: u32,
    pub body: Vec<u8>,
}
impl From<NfsError> for Failure {
    fn from(error: NfsError) -> Self {
        Self {
            status: error.0,
            body: Vec::new(),
        }
    }
}
impl From<u32> for Failure {
    fn from(status: u32) -> Self {
        NfsError(status).into()
    }
}
pub(super) type OpResult = std::result::Result<Encoder, Failure>;

pub(super) struct Context<'a> {
    pub principal: &'a Principal,
    pub state: &'a mut State,
    pub fs: &'a dyn FileSystem,
    pub config: &'a Config,
    pub trace: Option<&'a model::io::trace::Trace>,
}

pub(super) fn execute(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    saved: &mut Option<Handle>,
    context: &mut Context<'_>,
) -> OpResult {
    let principal = context.principal;
    let state = &mut *context.state;
    let fs = context.fs;
    let config = context.config;
    let mut out = Encoder::default();
    match op {
        3 => {
            let requested = input.u32()?;
            let attrs = attrs(*current, fs)?;
            let supported = requested & 0x2f;
            let mut granted = 0;
            if access(&attrs, principal, 4).is_ok() {
                granted |= 1;
            }
            if access(&attrs, principal, 1).is_ok() {
                granted |= 2 | 32;
            }
            if !config.read_only && access(&attrs, principal, 2).is_ok() {
                granted |= 4 | 8;
            }
            out.u32(supported);
            out.u32(granted & supported);
        }
        4 | 18 | 20 | 21 => {
            return opens::execute(op, input, current, principal, state, fs, config);
        }
        5 => {
            let offset = input.u64()?;
            let count = input.u32()?;
            let attrs = attrs(*current, fs)?;
            regular(&attrs)?;
            access(&attrs, principal, 2)?;
            fs.commit(attrs.inode, offset, count)?;
            out.fixed(&state.verifier);
        }
        6 => {
            let kind = input.u32()?;
            let target = match kind {
                5 => Some(input.string(4096)?),
                3 | 4 => {
                    input.u32()?;
                    input.u32()?;
                    None
                }
                _ => None,
            };
            let name = input.string(255)?;
            let (bits, mut set) = attributes::decode(input)?;
            component(&name)?;
            writable(config)?;
            let parent = directory(*current, fs, principal, 3)?;
            let kind = match kind {
                2 => Kind::Directory,
                5 => Kind::Symlink,
                _ => return Err(NOTSUPP.into()),
            };
            create_attrs(&parent, &mut set, principal, kind)?;
            set.symlink_target = target;
            let inode = fs.create(parent.inode, &name, kind, &set, None)?;
            let child = fs.getattr(inode)?;
            *current = Some((inode, child.generation));
            change(&mut out, parent.change, fs.getattr(parent.inode)?.change);
            out.bitmap(bits);
        }
        7 => {
            input.u64()?;
            return Err(NOTSUPP.into());
        }
        8 => {
            StateId::decode(input)?;
            return Err(BAD_STATEID.into());
        }
        9 => {
            let requested = input.bitmap()?;
            out = getattr::encode(requested, *current, fs, state, config, None)?;
        }
        10 => {
            let attrs = attrs(*current, fs)?;
            out.opaque(&handle(
                (attrs.inode, attrs.generation),
                state,
                fs.export_id(),
            ));
        }
        11 => {
            let name = input.string(255)?;
            component(&name)?;
            writable(config)?;
            let parent = directory(*current, fs, principal, 3)?;
            let source = attrs(*saved, fs)?;
            if source.kind == Kind::Directory {
                return Err(PERM.into());
            }
            fs.link(source.inode, parent.inode, &name)?;
            change(&mut out, parent.change, fs.getattr(parent.inode)?.change);
        }
        12 | 13 | 14 | 39 => return locks::execute(op, input, current, principal, state, fs),
        15 => {
            let name = input.string(255)?;
            component(&name)?;
            let parent = directory(*current, fs, principal, 1)?;
            let inode = fs.lookup(parent.inode, &name)?;
            let child = fs.getattr(inode)?;
            *current = Some((inode, child.generation));
        }
        16 => {
            let parent = directory(*current, fs, principal, 1)?;
            if parent.inode == fs.root() {
                return Err(NOENT.into());
            }
            let inode = fs.parent(parent.inode)?;
            let child = fs.getattr(inode)?;
            *current = Some((inode, child.generation));
        }
        17 | 37 => {
            let requested = input.bitmap()?;
            let expected = input.opaque(8192)?;
            let encoded = getattr::encode(requested, *current, fs, state, config, None)?;
            let mut d = Decoder::new(&encoded.bytes);
            let actual_bitmap = d.bitmap()?;
            let actual = d.opaque(8192)?;
            if actual_bitmap != requested {
                return Err(ATTRNOTSUPP.into());
            }
            if op == 17 && actual == expected {
                return Err(SAME.into());
            }
            if op == 37 && actual != expected {
                return Err(NOT_SAME.into());
            }
        }
        19 => {
            input.bool()?;
            return Err(NOTSUPP.into());
        }
        22 => {
            let bytes = input.opaque(128)?;
            let h = decode_handle(bytes, state, fs.export_id())?;
            attrs(Some(h), fs)?;
            *current = Some(h);
        }
        23 | 24 => {
            let root = fs.getattr(fs.root())?;
            *current = Some((root.inode, root.generation));
        }
        25 => {
            let id = StateId::decode(input)?;
            let offset = input.u64()?;
            let requested = input.u32()?.min(config.max_io_bytes);
            let attrs = attrs(*current, fs)?;
            check_read(&attrs, state, id, principal)?;
            let available = attrs.size.saturating_sub(offset).min(requested as u64) as usize;
            let mut bytes = vec![0; available];
            let count = fs.read(attrs.inode, offset, &mut bytes)?;
            if count > available || (count == 0 && available != 0) {
                return Err(SERVERFAULT.into());
            }
            out.bool(offset.saturating_add(count as u64) >= attrs.size);
            out.opaque(&bytes[..count]);
        }
        26 => {
            let cookie = input.u64()?;
            let verifier: [u8; 8] = input.fixed(8)?.try_into().unwrap();
            let _dircount = input.u32()?;
            let maxcount = (input.u32()? as usize).min(config.max_io_bytes as usize);
            let requested = input.bitmap()?;
            let parent = directory(*current, fs, principal, 5)?;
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
                let encoded = getattr::encode_known(requested, attrs, fs, state, config)?;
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
        }
        27 => {
            let attrs = attrs(*current, fs)?;
            if attrs.kind != Kind::Symlink {
                return Err(INVAL.into());
            }
            let target = fs.readlink(attrs.inode)?;
            if target.len() > 4096 {
                return Err(SERVERFAULT.into());
            }
            out.string(&target);
        }
        28 => {
            let name = input.string(255)?;
            component(&name)?;
            writable(config)?;
            let parent = directory(*current, fs, principal, 3)?;
            sticky(&parent, fs.lookup(parent.inode, &name)?, fs, principal)?;
            fs.remove(parent.inode, &name)?;
            change(&mut out, parent.change, fs.getattr(parent.inode)?.change);
        }
        29 => {
            let source = input.string(255)?;
            let target = input.string(255)?;
            component(&source)?;
            component(&target)?;
            writable(config)?;
            let from = directory(*saved, fs, principal, 3)?;
            let to = directory(*current, fs, principal, 3)?;
            sticky(&from, fs.lookup(from.inode, &source)?, fs, principal)?;
            match fs.lookup(to.inode, &target) {
                Ok(inode) => sticky(&to, inode, fs, principal)?,
                Err(NfsError(NOENT)) => {}
                Err(error) => return Err(error.into()),
            }
            fs.rename(from.inode, &source, to.inode, &target)?;
            change(&mut out, from.change, fs.getattr(from.inode)?.change);
            change(&mut out, to.change, fs.getattr(to.inode)?.change);
        }
        30 => {
            state.renew(input.u64()?, principal.uid)?;
        }
        31 => {
            if saved.is_none() {
                return Err(10030u32.into());
            }
            attrs(*saved, fs)?;
            *current = *saved;
        }
        32 => {
            attrs(*current, fs)?;
            *saved = *current;
        }
        33 => {
            let name = input.string(255)?;
            component(&name)?;
            let parent = directory(*current, fs, principal, 1)?;
            fs.lookup(parent.inode, &name)?;
            out.u32(1);
            out.u32(1);
        }
        34 => {
            let id = StateId::decode(input)?;
            let (bits, set) = attributes::decode(input)?;
            writable(config)?;
            let attrs = attrs(*current, fs)?;
            setattr_allowed(&attrs, &set, principal)?;
            if set.size.is_some() {
                regular(&attrs)?;
                check_io(state, &attrs, id, principal, true)?;
            }
            fs.setattr(attrs.inode, &set)?;
            out.bitmap(bits);
        }
        35 => {
            let verifier = input.fixed(8)?.try_into().unwrap();
            let name = input.opaque(1024)?;
            input.u32()?;
            input.string(32)?;
            input.string(128)?;
            input.u32()?;
            let (id, confirm) = state.set_client(name, verifier, principal.uid)?;
            out.u64(id);
            out.fixed(&confirm);
        }
        36 => {
            let id = input.u64()?;
            let confirm = input.fixed(8)?.try_into().unwrap();
            state.confirm(id, confirm, principal.uid, fs)?;
        }
        38 => {
            let id = StateId::decode(input)?;
            let offset = input.u64()?;
            let stable = input.u32()?;
            if stable > 2 {
                return Err(INVAL.into());
            }
            let bytes = input.opaque(config.max_io_bytes as usize)?;
            if offset
                .checked_add(bytes.len() as u64)
                .is_none_or(|end| end > i64::MAX as u64)
            {
                return Err(FBIG.into());
            }
            writable(config)?;
            let attrs = attrs(*current, fs)?;
            authorize_write(state, &attrs, id, principal)?;
            if let Some(trace) = context.trace {
                trace.mark_nfs_write_authorized();
            }
            let written = write_file_sync(fs, &attrs, offset, bytes)?;
            out.u32(written as u32);
            out.u32(2);
            out.fixed(&state.verifier);
        }
        _ => return Err(OP_ILLEGAL.into()),
    }
    Ok(out)
}

fn sticky(
    parent: &Attributes,
    inode: u64,
    fs: &dyn FileSystem,
    principal: &Principal,
) -> Result<()> {
    if parent.mode & 0o1000 != 0
        && principal.uid != 0
        && principal.uid != parent.uid
        && principal.uid != fs.getattr(inode)?.uid
    {
        return Err(NfsError(PERM));
    }
    Ok(())
}
pub(super) fn attrs(current: Option<Handle>, fs: &dyn FileSystem) -> Result<Attributes> {
    let handle = current.ok_or(NfsError(NOFILEHANDLE))?;
    handle_attributes(handle, fs.getattr(handle.0))
}

pub(super) fn handle_attributes(
    (inode, generation): Handle,
    input: Result<Attributes>,
) -> Result<Attributes> {
    let attrs = input.map_err(|error| {
        if error.0 == NOENT {
            NfsError(STALE)
        } else {
            error
        }
    })?;
    if attrs.inode != inode || attrs.generation != generation {
        return Err(NfsError(STALE));
    }
    Ok(attrs)
}
pub(super) fn directory(
    current: Option<Handle>,
    fs: &dyn FileSystem,
    p: &Principal,
    bits: u32,
) -> Result<Attributes> {
    let attrs = attrs(current, fs)?;
    if attrs.kind != Kind::Directory {
        return Err(NfsError(NOTDIR));
    }
    access(&attrs, p, bits)?;
    Ok(attrs)
}
pub(super) fn regular(attrs: &Attributes) -> Result<()> {
    if attrs.kind == Kind::Directory {
        Err(NfsError(ISDIR))
    } else if attrs.kind != Kind::File {
        Err(NfsError(INVAL))
    } else {
        Ok(())
    }
}
pub(super) fn access(attrs: &Attributes, p: &Principal, bits: u32) -> Result<()> {
    if p.uid == 0 {
        return Ok(());
    }
    let shift = if p.uid == attrs.uid {
        6
    } else if p.gid == attrs.gid || p.groups.contains(&attrs.gid) {
        3
    } else {
        0
    };
    if ((attrs.mode >> shift) & bits) == bits {
        Ok(())
    } else {
        Err(NfsError(ACCESS))
    }
}
pub(super) fn writable(config: &Config) -> Result<()> {
    if config.read_only {
        Err(NfsError(ROFS))
    } else {
        Ok(())
    }
}
pub(super) fn create_attrs(
    parent: &Attributes,
    set: &mut SetAttributes,
    p: &Principal,
    kind: Kind,
) -> Result<()> {
    if p.uid != 0 && set.uid.is_some_and(|uid| uid != p.uid) {
        return Err(NfsError(PERM));
    }
    if p.uid != 0
        && set
            .gid
            .is_some_and(|gid| gid != p.gid && !p.groups.contains(&gid))
    {
        return Err(NfsError(PERM));
    }
    set.uid = Some(set.uid.unwrap_or(p.uid));
    set.gid = Some(if parent.mode & 0o2000 != 0 {
        parent.gid
    } else {
        set.gid.unwrap_or(p.gid)
    });
    if set.mode.is_none() {
        set.mode = Some(if kind == Kind::Directory {
            0o700
        } else {
            0o600
        });
    }
    if kind == Kind::Directory && parent.mode & 0o2000 != 0 {
        set.mode = Some(set.mode.unwrap() | 0o2000);
    }
    Ok(())
}
pub(super) fn setattr_allowed(
    attrs: &Attributes,
    set: &SetAttributes,
    p: &Principal,
) -> Result<()> {
    if set.size.is_some() {
        access(attrs, p, 2)?;
    }
    if (set.mode.is_some()
        || set.atime.is_some()
        || set.mtime.is_some()
        || set.atime_now
        || set.mtime_now)
        && p.uid != 0
        && p.uid != attrs.uid
    {
        return Err(NfsError(PERM));
    }
    if p.uid != 0
        && (set.uid.is_some_and(|uid| uid != attrs.uid)
            || set.gid.is_some_and(|gid| {
                p.uid != attrs.uid || (gid != p.gid && !p.groups.contains(&gid))
            }))
    {
        return Err(NfsError(PERM));
    }
    Ok(())
}
pub(super) fn change(out: &mut Encoder, before: u64, after: u64) {
    out.bool(false);
    out.u64(before);
    out.u64(after);
}
pub(super) fn handle(current: Handle, state: &State, export: [u8; 16]) -> Vec<u8> {
    let mut out = Encoder::default();
    out.u64(current.0);
    out.u64(current.1);
    let mut input = export.to_vec();
    input.extend_from_slice(&out.bytes);
    out.fixed(&blake3::keyed_hash(&state.secret, &input).as_bytes()[..16]);
    out.bytes
}
pub(super) fn decode_handle(bytes: &[u8], state: &State, export: [u8; 16]) -> Result<Handle> {
    if bytes.len() != 32 {
        return Err(NfsError(BADHANDLE));
    }
    let mut d = Decoder::new(bytes);
    let inode = d.u64()?;
    let generation = d.u64()?;
    let correct = handle((inode, generation), state, export);
    let mismatch = correct
        .iter()
        .zip(bytes)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if mismatch != 0 {
        return Err(NfsError(BADHANDLE));
    }
    Ok((inode, generation))
}

pub(super) fn check_read(
    attrs: &Attributes,
    state: &mut State,
    id: StateId,
    principal: &Principal,
) -> Result<()> {
    regular(attrs)?;
    check_io(state, attrs, id, principal, false)?;
    access(attrs, principal, 4)
}

pub(super) fn check_io(
    state: &mut State,
    attrs: &Attributes,
    id: StateId,
    p: &Principal,
    write: bool,
) -> Result<()> {
    if id.anonymous() || (!write && id.sequence == u32::MAX && id.other == [255; 12]) {
        if state.grace() {
            return Err(NfsError(GRACE));
        }
        if state
            .opens
            .values()
            .any(|open| open.inode == attrs.inode && open.deny & (if write { 2 } else { 1 }) != 0)
        {
            return Err(NfsError(SHARE_DENIED));
        }
        if state
            .locks
            .values()
            .any(|lock| lock.inode == attrs.inode && !lock.ranges.is_empty())
        {
            return Err(NfsError(LOCKED));
        }
        return Ok(());
    }
    let token = state.state_token(id)?;
    let open_token = if let Some(lock) = state.locks.get(&token) {
        State::check_owner(&lock.owner, p.uid)?;
        State::check_state_sequence(id, lock.sequence)?;
        lock.open_token
    } else {
        token
    };
    let open = state.opens.get(&open_token).ok_or(NfsError(BAD_STATEID))?;
    if token == open_token {
        State::check_state_sequence(id, open.sequence)?;
    }
    if open.inode != attrs.inode || open.generation != attrs.generation || !open.confirmed {
        return Err(NfsError(BAD_STATEID));
    }
    if open.access & (if write { 2 } else { 1 }) == 0 {
        return Err(NfsError(OPENMODE));
    }
    let client = open.owner.client;
    State::check_owner(&open.owner, p.uid)?;
    state.client(client)?;
    Ok(())
}

pub(super) fn authorize_write(
    state: &mut State,
    attrs: &Attributes,
    id: StateId,
    principal: &Principal,
) -> Result<()> {
    regular(attrs)?;
    check_io(state, attrs, id, principal, true)?;
    access(attrs, principal, 2)
}

pub(super) fn write_file_sync(
    fs: &dyn FileSystem,
    attrs: &Attributes,
    offset: u64,
    bytes: &[u8],
) -> Result<usize> {
    let written = fs.write_checked(attrs.inode, attrs.generation, attrs.change, offset, bytes)?;
    if written > bytes.len() || (written == 0 && !bytes.is_empty()) {
        return Err(NfsError(SERVERFAULT));
    }
    Ok(written)
}

pub(super) fn sequenced<F>(
    state: &mut State,
    key: OwnerKey,
    sequence: u32,
    digest: [u8; 32],
    current: &mut Option<Handle>,
    token: Option<u64>,
    apply: F,
) -> OpResult
where
    F: FnOnce(&mut State, &mut Option<Handle>) -> OpResult,
{
    if let Some(cached) = state.sequence(&key, sequence, digest)? {
        *current = cached.current;
        return if cached.status == OK {
            Ok(Encoder {
                bytes: cached.payload,
            })
        } else {
            Err(Failure {
                status: cached.status,
                body: cached.payload,
            })
        };
    }
    let result = apply(state, current);
    let (status, payload) = match &result {
        Ok(out) => (OK, out.bytes.clone()),
        Err(error) => (error.status, error.body.clone()),
    };
    state.cache(
        &key,
        Cached {
            sequence,
            digest,
            status,
            payload,
            current: *current,
            token,
        },
    );
    result
}

pub(super) fn request_digest(op: u32, bytes: &[u8], current: Option<Handle>) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(&op.to_be_bytes());
    if let Some((inode, generation)) = current {
        hash.update(&[1]);
        hash.update(&inode.to_be_bytes());
        hash.update(&generation.to_be_bytes());
    } else {
        hash.update(&[0]);
    }
    hash.update(bytes);
    *hash.finalize().as_bytes()
}
