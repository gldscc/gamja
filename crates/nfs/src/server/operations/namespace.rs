//! NFSv4 namespace operations (`CREATE`, `LINK`, `LOOKUP`, `LOOKUPP`, `READLINK`, `REMOVE`, `RENAME`).

use super::{
    Context, Handle, OpResult, attrs, change, component, create_attrs, directory, sticky, writable,
};
use crate::wire::{attributes, *};
use contracts::files::FileKind;

pub(super) fn op_create(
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

pub(super) fn op_link(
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

pub(super) fn op_lookup(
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

pub(super) fn op_lookupp(current: &mut Option<Handle>, context: &Context<'_>) -> OpResult {
    let parent = directory(*current, context.fs, context.principal, 1)?;
    if parent.inode == context.fs.root() {
        return Err(NOENT.into());
    }
    let inode = context.fs.parent(parent.inode)?;
    let child = context.fs.getattr(inode)?;
    *current = Some((inode, child.generation));
    Ok(Encoder::default())
}

pub(super) fn op_readlink(current: Option<Handle>, context: &Context<'_>) -> OpResult {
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

pub(super) fn op_remove(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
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

pub(super) fn op_rename(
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
