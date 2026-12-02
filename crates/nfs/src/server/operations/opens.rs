use super::*;
use crate::state::{Open, OwnerKey};
use contracts::files::{FileAttributes, FileKind, FileSetAttributes};

type CreateSpec = (u32, u64, FileSetAttributes, Option<[u8; 8]>);

struct OpenArgs {
    sequence: u32,
    access_bits: u32,
    deny: u32,
    client: u64,
    owner: Vec<u8>,
    create: Option<CreateSpec>,
    claim: u32,
    name: Option<String>,
}

struct ResolvedOpenTarget {
    attrs: FileAttributes,
    before: u64,
    after: u64,
    attrset: u64,
    pending_attributes: Option<FileSetAttributes>,
}

pub(super) fn execute(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
    config: &Config,
) -> OpResult {
    if op == 18 {
        execute_open(op, input, current, principal, state, fs, config)
    } else {
        execute_open_state_op(op, input, current, principal, state, fs)
    }
}

fn execute_open(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
    config: &Config,
) -> OpResult {
    let start = input.position();
    let args = decode_open_args(input)?;
    if args.access_bits == 0 || args.access_bits & !3 != 0 || args.deny & !3 != 0 {
        return Err(INVAL.into());
    }
    if args.owner.is_empty() {
        return Err(BADOWNER.into());
    }
    state.client(args.client)?;
    let key = OwnerKey {
        kind: 0,
        client: args.client,
        uid: principal.uid,
        name: args.owner.clone(),
    };
    let digest = request_digest(op, input.slice(start, input.position()), *current);
    sequenced(
        state,
        key.clone(),
        args.sequence,
        digest,
        current,
        None,
        move |state, current| apply_open(state, current, args, key, principal, fs, config),
    )
}

fn decode_open_args(input: &mut Decoder<'_>) -> std::result::Result<OpenArgs, Failure> {
    let sequence = input.u32()?;
    let access_bits = input.u32()?;
    let deny = input.u32()?;
    let client = input.u64()?;
    let owner = input.opaque(1024)?.to_vec();
    let create = match input.u32()? {
        0 => None,
        1 => {
            let mode = input.u32()?;
            match mode {
                0 | 1 => {
                    let (bits, set) = attributes::decode(input)?;
                    Some((mode, bits, set, None))
                }
                2 => {
                    let verifier = input.array::<8>()?;
                    Some((mode, 0, FileSetAttributes::default(), Some(verifier)))
                }
                _ => return Err(BADXDR.into()),
            }
        }
        _ => return Err(BADXDR.into()),
    };
    let claim = input.u32()?;
    let name = match claim {
        0 => Some(input.string(255)?),
        1 => {
            let delegation = input.u32()?;
            if delegation > 3 {
                return Err(BADXDR.into());
            }
            None
        }
        2 => {
            StateId::decode(input)?;
            input.string(255)?;
            return Err(NOTSUPP.into());
        }
        3 => {
            input.string(255)?;
            return Err(NOTSUPP.into());
        }
        _ => return Err(BADXDR.into()),
    };
    Ok(OpenArgs {
        sequence,
        access_bits,
        deny,
        client,
        owner,
        create,
        claim,
        name,
    })
}

fn apply_open(
    state: &mut State,
    current: &mut Option<Handle>,
    args: OpenArgs,
    key: OwnerKey,
    principal: &Principal,
    fs: &dyn FileSystem,
    config: &Config,
) -> OpResult {
    validate_open_grace(state, args.claim, args.client, args.create.is_some())?;
    if args.access_bits & 2 != 0 {
        writable(config)?;
    }
    let resolved = resolve_open_target(
        state,
        current,
        args.name.as_deref(),
        args.create,
        principal,
        fs,
        config,
    )?;
    regular(&resolved.attrs)?;
    if args.access_bits & 1 != 0 {
        access(&resolved.attrs, principal, 4)?;
    }
    if args.access_bits & 2 != 0 {
        access(&resolved.attrs, principal, 2)?;
    }
    if state.opens.values().any(|open| {
        open.inode == resolved.attrs.inode
            && open.owner != key
            && ((open.deny & args.access_bits) != 0 || (args.deny & open.access) != 0)
    }) {
        return Err(SHARE_DENIED.into());
    }
    if let Some(set) = &resolved.pending_attributes {
        fs.setattr(resolved.attrs.inode, set)?;
    }
    let confirmed = args.claim == 1 || state.owners.get(&key).is_some_and(|owner| owner.confirmed);
    let token = upsert_open_state(
        state,
        &resolved.attrs,
        &key,
        args.access_bits,
        args.deny,
        confirmed,
        fs,
    )?;
    if args.claim == 1 {
        state
            .owners
            .get_mut(&key)
            .ok_or(NfsError(SERVERFAULT))?
            .confirmed = true;
    }
    let mut out = Encoder::default();
    state
        .stateid(token, state.opens[&token].sequence)
        .encode(&mut out);
    change(&mut out, resolved.before, resolved.after);
    out.u32(1 | if confirmed { 0 } else { 2 });
    out.bitmap(resolved.attrset);
    out.u32(0);
    Ok(out)
}

fn validate_open_grace(
    state: &State,
    claim: u32,
    client: u64,
    has_create: bool,
) -> std::result::Result<(), Failure> {
    if claim == 1 {
        if !state.grace() {
            return Err(NO_GRACE.into());
        }
        if !state.reclaim_allowed(client) {
            return Err(RECLAIM_BAD.into());
        }
        if has_create {
            return Err(INVAL.into());
        }
    } else if state.grace() {
        return Err(GRACE.into());
    }
    Ok(())
}

fn resolve_open_target(
    state: &State,
    current: &mut Option<Handle>,
    name: Option<&str>,
    create: Option<CreateSpec>,
    principal: &Principal,
    fs: &dyn FileSystem,
    config: &Config,
) -> std::result::Result<ResolvedOpenTarget, Failure> {
    let Some(name) = name else {
        return Ok(ResolvedOpenTarget {
            attrs: attrs(*current, fs)?,
            before: 0,
            after: 0,
            attrset: 0,
            pending_attributes: None,
        });
    };
    component(name)?;
    let parent = directory(*current, fs, principal, 1)?;
    let before = parent.change;
    let mut attrset = 0;
    let mut pending_attributes = None;
    let inode = match fs.lookup(parent.inode, name) {
        Ok(inode) => {
            if let Some((mode, bits, set, verifier)) = &create {
                match mode {
                    1 => return Err(EXIST.into()),
                    2 => {
                        if fs.getattr(inode)?.exclusive_verifier != *verifier {
                            return Err(EXIST.into());
                        }
                    }
                    0 => {
                        if *bits != 0 {
                            writable(config)?;
                            let original = fs.getattr(inode)?;
                            setattr_allowed(&original, set, principal)?;
                            pending_attributes = Some(set.clone());
                            attrset = *bits;
                        }
                    }
                    _ => return Err(BADXDR.into()),
                }
            }
            inode
        }
        Err(NfsError(NOENT)) => {
            let Some((_, bits, mut set, verifier)) = create else {
                return Err(NOENT.into());
            };
            writable(config)?;
            access(&parent, principal, 3)?;
            if state.opens.len() >= state.max_states {
                return Err(RESOURCE.into());
            }
            create_attrs(&parent, &mut set, principal, FileKind::File)?;
            let inode = fs.create(parent.inode, name, FileKind::File, &set, verifier)?;
            attrset = bits;
            inode
        }
        Err(error) => return Err(error.into()),
    };
    let after = fs.getattr(parent.inode)?.change;
    let target = fs.getattr(inode)?;
    *current = Some((inode, target.generation));
    Ok(ResolvedOpenTarget {
        attrs: target,
        before,
        after,
        attrset,
        pending_attributes,
    })
}

fn upsert_open_state(
    state: &mut State,
    target: &FileAttributes,
    key: &OwnerKey,
    access_bits: u32,
    deny: u32,
    confirmed: bool,
    fs: &dyn FileSystem,
) -> std::result::Result<u64, Failure> {
    let existing = state
        .opens
        .iter()
        .find(|(_, open)| open.inode == target.inode && open.owner == *key)
        .map(|(token, _)| *token);
    if let Some(token) = existing {
        let open = state.opens.get_mut(&token).ok_or(NfsError(BAD_STATEID))?;
        open.access |= access_bits;
        open.deny |= deny;
        open.sequence = open.sequence.wrapping_add(1);
        open.confirmed |= confirmed;
        return Ok(token);
    }
    if state.opens.len() >= state.max_states {
        return Err(RESOURCE.into());
    }
    let token = state.token()?;
    fs.open(target.inode)?;
    state.opens.insert(
        token,
        Open {
            inode: target.inode,
            generation: target.generation,
            owner: key.clone(),
            access: access_bits,
            deny,
            sequence: 1,
            confirmed,
        },
    );
    Ok(token)
}

fn execute_open_state_op(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
) -> OpResult {
    let start = input.position();
    let (id, sequence) = if op == 4 {
        let sequence = input.u32()?;
        (StateId::decode(input)?, sequence)
    } else {
        (StateId::decode(input)?, input.u32()?)
    };
    let access_bits = if op == 21 {
        Some((input.u32()?, input.u32()?))
    } else {
        None
    };
    let token = state.state_token(id)?;
    let key = state.owner_for_token(token)?;
    if key.kind != 0 {
        return Err(BAD_STATEID.into());
    }
    State::check_owner(&key, principal.uid)?;
    state.client(key.client)?;
    let digest = request_digest(op, input.slice(start, input.position()), *current);
    sequenced(
        state,
        key.clone(),
        sequence,
        digest,
        current,
        Some(token),
        move |state, current| {
            let target = attrs(*current, fs)?;
            let open = state.opens.get(&token).ok_or(NfsError(BAD_STATEID))?;
            State::check_state_sequence(id, open.sequence)?;
            if open.inode != target.inode || open.generation != target.generation {
                return Err(BAD_STATEID.into());
            }
            match op {
                20 => confirm_open(state, token, &key),
                21 => downgrade_open(state, token, access_bits),
                4 => close_open(state, token, fs),
                _ => Err(OP_ILLEGAL.into()),
            }
        },
    )
}

fn confirm_open(state: &mut State, token: u64, key: &OwnerKey) -> OpResult {
    let open = state.opens.get(&token).ok_or(NfsError(BAD_STATEID))?;
    if open.confirmed {
        return Err(BAD_STATEID.into());
    }
    let open = state.opens.get_mut(&token).ok_or(NfsError(BAD_STATEID))?;
    open.confirmed = true;
    open.sequence = open.sequence.wrapping_add(1);
    state
        .owners
        .get_mut(key)
        .ok_or(NfsError(SERVERFAULT))?
        .confirmed = true;
    let mut out = Encoder::default();
    state
        .stateid(token, state.opens[&token].sequence)
        .encode(&mut out);
    Ok(out)
}

fn downgrade_open(state: &mut State, token: u64, access_bits: Option<(u32, u32)>) -> OpResult {
    let (access_bits, deny) = access_bits.ok_or(NfsError(SERVERFAULT))?;
    let open = state.opens.get(&token).ok_or(NfsError(BAD_STATEID))?;
    if access_bits == 0 || access_bits & !open.access != 0 || deny & !open.deny != 0 {
        return Err(INVAL.into());
    }
    let open = state.opens.get_mut(&token).ok_or(NfsError(BAD_STATEID))?;
    open.access = access_bits;
    open.deny = deny;
    open.sequence = open.sequence.wrapping_add(1);
    let mut out = Encoder::default();
    state
        .stateid(token, state.opens[&token].sequence)
        .encode(&mut out);
    Ok(out)
}

fn close_open(state: &mut State, token: u64, fs: &dyn FileSystem) -> OpResult {
    if state
        .locks
        .values()
        .any(|lock| lock.open_token == token && !lock.ranges.is_empty())
    {
        return Err(LOCKS_HELD.into());
    }
    let open = state.opens.get(&token).ok_or(NfsError(BAD_STATEID))?;
    let inode = open.inode;
    let next = open.sequence.wrapping_add(1);
    fs.close(inode)?;
    state.opens.remove(&token);
    state.locks.retain(|_, lock| lock.open_token != token);
    let mut out = Encoder::default();
    state.stateid(token, next).encode(&mut out);
    Ok(out)
}
