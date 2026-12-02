use contracts::files::FileKind;
pub(super) mod getattr;
mod locks;
mod opens;
mod support;

use super::Config;
use crate::{
    filesystem::FileSystem,
    rpc::Principal,
    state::State,
    wire::{attributes, *},
};
pub(super) use support::*;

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
    match op {
        3 => op_access(input, *current, context),
        4 | 18 | 20 | 21 => opens::execute(
            op,
            input,
            current,
            context.principal,
            context.state,
            context.fs,
            context.config,
        ),
        5 => op_commit(input, *current, context),
        6 => op_create(input, current, context),
        7 => {
            input.u64()?;
            Err(NOTSUPP.into())
        }
        8 => {
            StateId::decode(input)?;
            Err(BAD_STATEID.into())
        }
        9 => {
            let requested = input.bitmap()?;
            Ok(getattr::encode(
                requested,
                *current,
                context.fs,
                context.state,
                context.config,
                None,
            )?)
        }
        10 => op_getfh(*current, context),
        11 => op_link(input, *current, *saved, context),
        12 | 13 | 14 | 39 => locks::execute(
            op,
            input,
            current,
            context.principal,
            context.state,
            context.fs,
        ),
        15 => op_lookup(input, current, context),
        16 => op_lookupp(current, context),
        17 | 37 => op_verify(op, input, *current, context),
        19 => {
            input.bool()?;
            Err(NOTSUPP.into())
        }
        22 => op_putfh(input, current, context),
        23 | 24 => {
            let root = context.fs.getattr(context.fs.root())?;
            *current = Some((root.inode, root.generation));
            Ok(Encoder::default())
        }
        25 => op_read(input, *current, context),
        26 => op_readdir(input, *current, context),
        27 => op_readlink(*current, context),
        28 => op_remove(input, *current, context),
        29 => op_rename(input, *current, *saved, context),
        30 => {
            context.state.renew(input.u64()?, context.principal.uid)?;
            Ok(Encoder::default())
        }
        31 => {
            if saved.is_none() {
                return Err(10030u32.into());
            }
            attrs(*saved, context.fs)?;
            *current = *saved;
            Ok(Encoder::default())
        }
        32 => {
            attrs(*current, context.fs)?;
            *saved = *current;
            Ok(Encoder::default())
        }
        33 => op_secinfo(input, *current, context),
        34 => op_setattr(input, *current, context),
        35 => op_setclientid(input, context),
        36 => {
            let id = input.u64()?;
            let confirm = input.array::<8>()?;
            context
                .state
                .confirm(id, confirm, context.principal.uid, context.fs)?;
            Ok(Encoder::default())
        }
        38 => op_write(input, *current, context),
        _ => Err(OP_ILLEGAL.into()),
    }
}

fn op_access(input: &mut Decoder<'_>, current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let requested = input.u32()?;
    let attrs = attrs(current, context.fs)?;
    let supported = requested & 0x2f;
    let mut granted = 0;
    if access(&attrs, context.principal, 4).is_ok() {
        granted |= 1;
    }
    if access(&attrs, context.principal, 1).is_ok() {
        granted |= 2 | 32;
    }
    if !context.config.read_only && access(&attrs, context.principal, 2).is_ok() {
        granted |= 4 | 8;
    }
    let mut out = Encoder::default();
    out.u32(supported);
    out.u32(granted & supported);
    Ok(out)
}

fn op_commit(input: &mut Decoder<'_>, current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let offset = input.u64()?;
    let count = input.u32()?;
    let attrs = attrs(current, context.fs)?;
    regular(&attrs)?;
    access(&attrs, context.principal, 2)?;
    context.fs.commit(attrs.inode, offset, count)?;
    let mut out = Encoder::default();
    out.fixed(&context.state.verifier);
    Ok(out)
}

fn op_create(
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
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
    writable(context.config)?;
    let parent = directory(*current, context.fs, context.principal, 3)?;
    let kind = match kind {
        2 => FileKind::Directory,
        5 => FileKind::Symlink,
        _ => return Err(NOTSUPP.into()),
    };
    create_attrs(&parent, &mut set, context.principal, kind)?;
    set.symlink_target = target;
    let inode = context.fs.create(parent.inode, &name, kind, &set, None)?;
    let child = context.fs.getattr(inode)?;
    *current = Some((inode, child.generation));
    let mut out = Encoder::default();
    change(
        &mut out,
        parent.change,
        context.fs.getattr(parent.inode)?.change,
    );
    out.bitmap(bits);
    Ok(out)
}

fn op_getfh(current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let attrs = attrs(current, context.fs)?;
    let mut out = Encoder::default();
    out.opaque(&handle(
        (attrs.inode, attrs.generation),
        context.state,
        context.fs.export_id(),
    ));
    Ok(out)
}

fn op_link(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    saved: Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
    let name = input.string(255)?;
    component(&name)?;
    writable(context.config)?;
    let parent = directory(current, context.fs, context.principal, 3)?;
    let source = attrs(saved, context.fs)?;
    if source.kind == FileKind::Directory {
        return Err(PERM.into());
    }
    context.fs.link(source.inode, parent.inode, &name)?;
    let mut out = Encoder::default();
    change(
        &mut out,
        parent.change,
        context.fs.getattr(parent.inode)?.change,
    );
    Ok(out)
}

fn op_lookup(
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
    let name = input.string(255)?;
    component(&name)?;
    let parent = directory(*current, context.fs, context.principal, 1)?;
    let inode = context.fs.lookup(parent.inode, &name)?;
    let child = context.fs.getattr(inode)?;
    *current = Some((inode, child.generation));
    Ok(Encoder::default())
}

fn op_lookupp(current: &mut Option<Handle>, context: &Context<'_>) -> OpResult {
    let parent = directory(*current, context.fs, context.principal, 1)?;
    if parent.inode == context.fs.root() {
        return Err(NOENT.into());
    }
    let inode = context.fs.parent(parent.inode)?;
    let child = context.fs.getattr(inode)?;
    *current = Some((inode, child.generation));
    Ok(Encoder::default())
}

fn op_verify(
    op: u32,
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
    let requested = input.bitmap()?;
    let expected = input.opaque(8192)?;
    let encoded = getattr::encode(
        requested,
        current,
        context.fs,
        context.state,
        context.config,
        None,
    )?;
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
    Ok(Encoder::default())
}

fn op_putfh(
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
    let bytes = input.opaque(128)?;
    let h = decode_handle(bytes, context.state, context.fs.export_id())?;
    attrs(Some(h), context.fs)?;
    *current = Some(h);
    Ok(Encoder::default())
}

fn op_read(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    context: &mut Context<'_>,
) -> OpResult {
    let id = StateId::decode(input)?;
    let offset = input.u64()?;
    let requested = input.u32()?.min(context.config.max_io_bytes);
    let attrs = attrs(current, context.fs)?;
    check_read(&attrs, context.state, id, context.principal)?;
    let available = attrs.size.saturating_sub(offset).min(requested as u64) as usize;
    let mut bytes = vec![0; available];
    let count = context.fs.read(attrs.inode, offset, &mut bytes)?;
    if count > available || (count == 0 && available != 0) {
        return Err(SERVERFAULT.into());
    }
    let mut out = Encoder::default();
    out.bool(offset.saturating_add(count as u64) >= attrs.size);
    out.opaque(&bytes[..count]);
    Ok(out)
}

fn op_readdir(input: &mut Decoder<'_>, current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let cookie = input.u64()?;
    let verifier: [u8; 8] = input.array()?;
    let _dircount = input.u32()?;
    let maxcount = (input.u32()? as usize).min(context.config.max_io_bytes as usize);
    let requested = input.bitmap()?;
    let parent = directory(current, context.fs, context.principal, 5)?;
    let expected = parent.change.to_be_bytes();
    if cookie != 0 && verifier != expected {
        return Err(BAD_COOKIE.into());
    }
    if maxcount < 32 {
        return Err(TOOSMALL.into());
    }
    let page = context.fs.readdir(parent.inode, cookie, 128)?;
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
        let attrs = context.fs.getattr(entry.inode)?;
        let encoded =
            getattr::encode_known(requested, attrs, context.fs, context.state, context.config)?;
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

fn op_readlink(current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let attrs = attrs(current, context.fs)?;
    if attrs.kind != FileKind::Symlink {
        return Err(INVAL.into());
    }
    let target = context.fs.readlink(attrs.inode)?;
    if target.len() > 4096 {
        return Err(SERVERFAULT.into());
    }
    let mut out = Encoder::default();
    out.string(&target);
    Ok(out)
}

fn op_remove(input: &mut Decoder<'_>, current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let name = input.string(255)?;
    component(&name)?;
    writable(context.config)?;
    let parent = directory(current, context.fs, context.principal, 3)?;
    sticky(
        &parent,
        context.fs.lookup(parent.inode, &name)?,
        context.fs,
        context.principal,
    )?;
    context.fs.remove(parent.inode, &name)?;
    let mut out = Encoder::default();
    change(
        &mut out,
        parent.change,
        context.fs.getattr(parent.inode)?.change,
    );
    Ok(out)
}

fn op_rename(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    saved: Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
    let source = input.string(255)?;
    let target = input.string(255)?;
    component(&source)?;
    component(&target)?;
    writable(context.config)?;
    let from = directory(saved, context.fs, context.principal, 3)?;
    let to = directory(current, context.fs, context.principal, 3)?;
    sticky(
        &from,
        context.fs.lookup(from.inode, &source)?,
        context.fs,
        context.principal,
    )?;
    match context.fs.lookup(to.inode, &target) {
        Ok(inode) => sticky(&to, inode, context.fs, context.principal)?,
        Err(NfsError(NOENT)) => {}
        Err(error) => return Err(error.into()),
    }
    context.fs.rename(from.inode, &source, to.inode, &target)?;
    let mut out = Encoder::default();
    change(
        &mut out,
        from.change,
        context.fs.getattr(from.inode)?.change,
    );
    change(&mut out, to.change, context.fs.getattr(to.inode)?.change);
    Ok(out)
}

fn op_secinfo(input: &mut Decoder<'_>, current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let name = input.string(255)?;
    component(&name)?;
    let parent = directory(current, context.fs, context.principal, 1)?;
    context.fs.lookup(parent.inode, &name)?;
    let mut out = Encoder::default();
    out.u32(1);
    out.u32(1);
    Ok(out)
}

fn op_setattr(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    context: &mut Context<'_>,
) -> OpResult {
    let id = StateId::decode(input)?;
    let (bits, set) = attributes::decode(input)?;
    writable(context.config)?;
    let attrs = attrs(current, context.fs)?;
    setattr_allowed(&attrs, &set, context.principal)?;
    if set.size.is_some() {
        regular(&attrs)?;
        check_io(context.state, &attrs, id, context.principal, true)?;
    }
    context.fs.setattr(attrs.inode, &set)?;
    let mut out = Encoder::default();
    out.bitmap(bits);
    Ok(out)
}

fn op_setclientid(input: &mut Decoder<'_>, context: &mut Context<'_>) -> OpResult {
    let verifier = input.array::<8>()?;
    let name = input.opaque(1024)?;
    input.u32()?;
    input.string(32)?;
    input.string(128)?;
    input.u32()?;
    let (id, confirm) = context
        .state
        .set_client(name, verifier, context.principal.uid)?;
    let mut out = Encoder::default();
    out.u64(id);
    out.fixed(&confirm);
    Ok(out)
}

fn op_write(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    context: &mut Context<'_>,
) -> OpResult {
    let id = StateId::decode(input)?;
    let offset = input.u64()?;
    let stable = input.u32()?;
    if stable > 2 {
        return Err(INVAL.into());
    }
    let bytes = input.opaque(context.config.max_io_bytes as usize)?;
    if offset
        .checked_add(bytes.len() as u64)
        .is_none_or(|end| end > i64::MAX as u64)
    {
        return Err(FBIG.into());
    }
    writable(context.config)?;
    let attrs = attrs(current, context.fs)?;
    authorize_write(context.state, &attrs, id, context.principal)?;
    if let Some(trace) = context.trace {
        trace.mark_nfs_write_authorized();
    }
    let written = write_file_sync(context.fs, &attrs, offset, bytes)?;
    let mut out = Encoder::default();
    out.u32(written as u32);
    out.u32(2);
    out.fixed(&context.state.verifier);
    Ok(out)
}
