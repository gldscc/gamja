use super::*;
use crate::{
    filesystem::SetAttributes,
    state::{Open, OwnerKey},
};

pub(super) fn execute(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
    config: &Config,
) -> OpResult {
    let start = input.position();
    if op == 18 {
        let sequence = input.u32()?;
        let access_bits = input.u32()?;
        let deny = input.u32()?;
        let client = input.u64()?;
        let owner = input.opaque(1024)?.to_vec();
        let mut create = None;
        match input.u32()? {
            0 => {}
            1 => {
                let mode = input.u32()?;
                match mode {
                    0 | 1 => {
                        let (bits, set) = attributes::decode(input)?;
                        create = Some((mode, bits, set, None));
                    }
                    2 => {
                        let verifier = input.array::<8>()?;
                        create = Some((mode, 0, SetAttributes::default(), Some(verifier)));
                    }
                    _ => return Err(BADXDR.into()),
                }
            }
            _ => return Err(BADXDR.into()),
        }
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
        if access_bits == 0 || access_bits & !3 != 0 || deny & !3 != 0 {
            return Err(INVAL.into());
        }
        if owner.is_empty() {
            return Err(BADOWNER.into());
        }
        state.client(client)?;
        let key = OwnerKey {
            kind: 0,
            client,
            uid: principal.uid,
            name: owner,
        };
        let digest = request_digest(op, input.slice(start, input.position()), *current);
        return sequenced(
            state,
            key.clone(),
            sequence,
            digest,
            current,
            None,
            move |state, current| {
                if claim == 1 {
                    if !state.grace() {
                        return Err(NO_GRACE.into());
                    }
                    if !state.reclaim_allowed(client) {
                        return Err(RECLAIM_BAD.into());
                    }
                    if create.is_some() {
                        return Err(INVAL.into());
                    }
                } else if state.grace() {
                    return Err(GRACE.into());
                }
                if access_bits & 2 != 0 {
                    writable(config)?;
                }
                let mut before = 0;
                let mut after = 0;
                let mut attrset = 0;
                let mut pending_attributes = None;
                let target = if let Some(name) = name {
                    component(&name)?;
                    let parent = directory(*current, fs, principal, 1)?;
                    before = parent.change;
                    let inode = match fs.lookup(parent.inode, &name) {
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
                            create_attrs(&parent, &mut set, principal, Kind::File)?;
                            let inode =
                                fs.create(parent.inode, &name, Kind::File, &set, verifier)?;
                            attrset = bits;
                            inode
                        }
                        Err(error) => return Err(error.into()),
                    };
                    after = fs.getattr(parent.inode)?.change;
                    let attrs = fs.getattr(inode)?;
                    *current = Some((inode, attrs.generation));
                    attrs
                } else {
                    attrs(*current, fs)?
                };
                regular(&target)?;
                if access_bits & 1 != 0 {
                    access(&target, principal, 4)?;
                }
                if access_bits & 2 != 0 {
                    access(&target, principal, 2)?;
                }
                if state.opens.values().any(|open| {
                    open.inode == target.inode
                        && open.owner != key
                        && ((open.deny & access_bits) != 0 || (deny & open.access) != 0)
                }) {
                    return Err(SHARE_DENIED.into());
                }
                if let Some(set) = pending_attributes {
                    fs.setattr(target.inode, &set)?;
                }
                let confirmed =
                    claim == 1 || state.owners.get(&key).is_some_and(|owner| owner.confirmed);
                let existing = state
                    .opens
                    .iter()
                    .find(|(_, open)| open.inode == target.inode && open.owner == key)
                    .map(|(token, _)| *token);
                let token = if let Some(token) = existing {
                    let open = state.opens.get_mut(&token).ok_or(NfsError(BAD_STATEID))?;
                    open.access |= access_bits;
                    open.deny |= deny;
                    open.sequence = open.sequence.wrapping_add(1);
                    open.confirmed |= confirmed;
                    token
                } else {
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
                    token
                };
                if claim == 1 {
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
                change(&mut out, before, after);
                out.u32(1 | if confirmed { 0 } else { 2 });
                out.bitmap(attrset);
                out.u32(0);
                Ok(out)
            },
        );
    }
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
                20 => {
                    if open.confirmed {
                        return Err(BAD_STATEID.into());
                    }
                    let open = state.opens.get_mut(&token).ok_or(NfsError(BAD_STATEID))?;
                    open.confirmed = true;
                    open.sequence = open.sequence.wrapping_add(1);
                    state
                        .owners
                        .get_mut(&key)
                        .ok_or(NfsError(SERVERFAULT))?
                        .confirmed = true;
                    let mut out = Encoder::default();
                    state
                        .stateid(token, state.opens[&token].sequence)
                        .encode(&mut out);
                    Ok(out)
                }
                21 => {
                    let (access_bits, deny) = access_bits.ok_or(NfsError(SERVERFAULT))?;
                    if access_bits == 0 || access_bits & !open.access != 0 || deny & !open.deny != 0
                    {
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
                4 => {
                    if state
                        .locks
                        .values()
                        .any(|lock| lock.open_token == token && !lock.ranges.is_empty())
                    {
                        return Err(LOCKS_HELD.into());
                    }
                    let inode = open.inode;
                    let next = open.sequence.wrapping_add(1);
                    fs.close(inode)?;
                    state.opens.remove(&token);
                    state.locks.retain(|_, lock| lock.open_token != token);
                    let mut out = Encoder::default();
                    state.stateid(token, next).encode(&mut out);
                    Ok(out)
                }
                _ => Err(OP_ILLEGAL.into()),
            }
        },
    )
}
