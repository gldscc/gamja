//! NFSv4 data I/O and attribute mutation operations (`READ`, `WRITE`, `COMMIT`, `SETATTR`).

use super::{
    Context, Handle, OpResult, attrs, authorize_write, check_io, check_read, regular,
    setattr_allowed, writable, write_file_sync,
};
use crate::wire::{attributes, *};

pub(super) fn op_commit(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
    let offset = input.u64()?;
    let count = input.u32()?;
    let verifier = context.state.verifier()?;
    let attrs = attrs(current, context.fs)?;
    regular(&attrs)?;
    super::access(&attrs, context.principal, 2)?;
    context.fs.commit(attrs.inode, offset, count)?;
    let mut out = Encoder::default();
    out.fixed(&verifier);
    Ok(out)
}

pub(super) fn op_read(
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    context: &mut Context<'_>,
) -> OpResult {
    let id = StateId::decode(input)?;
    let offset = input.u64()?;
    let requested = input.u32()?.min(context.config.max_io_bytes);
    let attrs = attrs(current, context.fs)?;
    let state = context.state.state_mut()?;
    check_read(&attrs, state, id, context.principal)?;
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

pub(super) fn op_setattr(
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
        let state = context.state.state_mut()?;
        check_io(state, &attrs, id, context.principal, true)?;
    }
    context.fs.setattr(attrs.inode, &set)?;
    let mut out = Encoder::default();
    out.bitmap(bits);
    Ok(out)
}

pub(super) fn op_write(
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
    let verifier = {
        let state = context.state.state_mut()?;
        authorize_write(state, &attrs, id, context.principal)?;
        state.verifier
    };
    if let Some(trace) = context.trace {
        trace.mark_nfs_write_authorized();
    }
    let written = write_file_sync(context.fs, &attrs, offset, bytes)?;
    let mut out = Encoder::default();
    out.u32(written as u32);
    out.u32(2);
    out.fixed(&verifier);
    Ok(out)
}
