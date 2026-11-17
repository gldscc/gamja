use super::*;
use crate::state::{self, Lock, LockRange};

fn denied(value: state::Denied) -> Failure {
    let mut out = Encoder::default();
    out.u64(value.offset);
    out.u64(value.length);
    out.u32(value.kind);
    out.u64(value.client);
    out.opaque(&value.owner);
    Failure {
        status: DENIED,
        body: out.bytes,
    }
}

pub(super) fn execute(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
) -> OpResult {
    if op == 39 {
        let client = input.u64()?;
        let name = input.opaque(1024)?.to_vec();
        state.client(client)?;
        let key = OwnerKey {
            kind: 1,
            client,
            uid: principal.uid,
            name,
        };
        if state
            .locks
            .values()
            .any(|lock| lock.owner == key && !lock.ranges.is_empty())
        {
            return Err(LOCKS_HELD.into());
        }
        state.locks.retain(|_, lock| lock.owner != key);
        state.owners.remove(&key);
        return Ok(Encoder::default());
    }
    let start = input.position();
    let kind = input.u32()?;
    if op == 13 {
        let offset = input.u64()?;
        let length = input.u64()?;
        let client = input.u64()?;
        let name = input.opaque(1024)?.to_vec();
        state.client(client)?;
        if state.grace() {
            return Err(GRACE.into());
        }
        let attrs = attrs(*current, fs)?;
        regular(&attrs)?;
        let key = OwnerKey {
            kind: 1,
            client,
            uid: principal.uid,
            name,
        };
        let range = state::range(offset, length, kind)?;
        if let Some(conflict) = state.lock_conflict(attrs.inode, &key, &range) {
            return Err(denied(conflict));
        }
        return Ok(Encoder::default());
    }
    if op == 14 {
        let sequence = input.u32()?;
        let id = StateId::decode(input)?;
        let offset = input.u64()?;
        let length = input.u64()?;
        let token = state.state_token(id)?;
        let key = state.owner_for_token(token)?;
        if key.kind != 1 {
            return Err(BAD_STATEID.into());
        }
        State::check_owner(&key, principal.uid)?;
        state.client(key.client)?;
        let range = state::range(offset, length, kind)?;
        let digest = request_digest(op, input.slice(start, input.position()), *current);
        return sequenced(
            state,
            key,
            sequence,
            digest,
            current,
            Some(token),
            move |state, current| {
                let attrs = attrs(*current, fs)?;
                let total: usize = state.locks.values().map(|lock| lock.ranges.len()).sum();
                let lock = state.locks.get_mut(&token).ok_or(NfsError(BAD_STATEID))?;
                if lock.inode != attrs.inode {
                    return Err(BAD_STATEID.into());
                }
                State::check_state_sequence(id, lock.sequence)?;
                let mut ranges = Vec::new();
                for held in &lock.ranges {
                    if held.end <= range.offset || held.offset >= range.end {
                        ranges.push(held.clone());
                    } else {
                        if held.offset < range.offset {
                            ranges.push(LockRange {
                                offset: held.offset,
                                end: range.offset,
                                kind: held.kind,
                            });
                        }
                        if held.end > range.end {
                            ranges.push(LockRange {
                                offset: range.end,
                                end: held.end,
                                kind: held.kind,
                            });
                        }
                    }
                }
                if total - lock.ranges.len() + ranges.len() > state.max_states {
                    return Err(RESOURCE.into());
                }
                lock.ranges = ranges;
                lock.sequence = lock.sequence.wrapping_add(1);
                let sequence = lock.sequence;
                let mut out = Encoder::default();
                state.stateid(token, sequence).encode(&mut out);
                Ok(out)
            },
        );
    }
    let reclaim = input.bool()?;
    let offset = input.u64()?;
    let length = input.u64()?;
    let new_owner = input.bool()?;
    let (key, sequence, open_token, open_sequence, existing, previous_id) = if new_owner {
        let open_sequence = input.u32()?;
        let open_id = StateId::decode(input)?;
        let lock_sequence = input.u32()?;
        let client = input.u64()?;
        let name = input.opaque(1024)?.to_vec();
        let token = state.state_token(open_id)?;
        let open = state.opens.get(&token).ok_or(NfsError(BAD_STATEID))?;
        State::check_state_sequence(open_id, open.sequence)?;
        if open.owner.client != client || open.owner.uid != principal.uid {
            return Err(BAD_STATEID.into());
        }
        (
            OwnerKey {
                kind: 1,
                client,
                uid: principal.uid,
                name,
            },
            lock_sequence,
            token,
            Some((open.owner.clone(), open_sequence)),
            None,
            None,
        )
    } else {
        let id = StateId::decode(input)?;
        let sequence = input.u32()?;
        let token = state.state_token(id)?;
        let lock = state.locks.get(&token).ok_or(NfsError(BAD_STATEID))?;
        (
            lock.owner.clone(),
            sequence,
            lock.open_token,
            None,
            Some(token),
            Some(id),
        )
    };
    State::check_owner(&key, principal.uid)?;
    state.client(key.client)?;
    let range = state::range(offset, length, kind)?;
    let digest = request_digest(op, input.slice(start, input.position()), *current);
    let action = move |state: &mut State, current: &mut Option<Handle>| -> OpResult {
        sequenced(
            state,
            key.clone(),
            sequence,
            digest,
            current,
            existing,
            move |state, current| {
                if let Some(id) = previous_id {
                    State::check_state_sequence(
                        id,
                        state
                            .locks
                            .get(&existing.unwrap())
                            .ok_or(NfsError(BAD_STATEID))?
                            .sequence,
                    )?;
                }
                if reclaim {
                    if !state.grace() {
                        return Err(NO_GRACE.into());
                    }
                    if !state.reclaim_allowed(key.client) {
                        return Err(RECLAIM_BAD.into());
                    }
                } else if state.grace() {
                    return Err(GRACE.into());
                }
                let attrs = attrs(*current, fs)?;
                regular(&attrs)?;
                let open = state.opens.get(&open_token).ok_or(NfsError(BAD_STATEID))?;
                if open.inode != attrs.inode || !open.confirmed {
                    return Err(BAD_STATEID.into());
                }
                let access_bit = if state::write_lock(kind) { 2 } else { 1 };
                if open.access & access_bit == 0 {
                    return Err(OPENMODE.into());
                }
                if let Some(conflict) = state.lock_conflict(attrs.inode, &key, &range) {
                    return Err(denied(conflict));
                }
                let found = if let Some(token) = existing {
                    Some(token)
                } else if let Some((token, _)) = state
                    .locks
                    .iter()
                    .find(|(_, lock)| lock.owner == key && lock.inode == attrs.inode)
                {
                    Some(*token)
                } else {
                    None
                };
                let previous = found
                    .map(|token| state.locks[&token].ranges.as_slice())
                    .unwrap_or(&[]);
                let replacement = replace_ranges(previous, &range);
                let total: usize = state.locks.values().map(|lock| lock.ranges.len()).sum();
                if total - previous.len() + replacement.len() > state.max_states {
                    return Err(RESOURCE.into());
                }
                let token = if let Some(token) = found {
                    token
                } else {
                    if state.locks.len() >= state.max_states {
                        return Err(RESOURCE.into());
                    }
                    let token = state.token()?;
                    state.locks.insert(
                        token,
                        Lock {
                            inode: attrs.inode,
                            owner: key,
                            open_token,
                            sequence: 0,
                            ranges: Vec::new(),
                        },
                    );
                    token
                };
                let lock = state.locks.get_mut(&token).unwrap();
                lock.ranges = replacement;
                lock.sequence = lock.sequence.wrapping_add(1);
                let sequence = lock.sequence;
                let mut out = Encoder::default();
                state.stateid(token, sequence).encode(&mut out);
                Ok(out)
            },
        )
    };
    if let Some((open_key, sequence)) = open_sequence {
        sequenced(
            state,
            open_key,
            sequence,
            digest,
            current,
            Some(open_token),
            action,
        )
    } else {
        action(state, current)
    }
}

fn replace_ranges(previous: &[LockRange], added: &LockRange) -> Vec<LockRange> {
    let mut ranges = Vec::with_capacity(previous.len() + 2);
    for held in previous {
        if held.end <= added.offset || held.offset >= added.end {
            ranges.push(held.clone());
        } else {
            if held.offset < added.offset {
                ranges.push(LockRange {
                    offset: held.offset,
                    end: added.offset,
                    kind: held.kind,
                });
            }
            if held.end > added.end {
                ranges.push(LockRange {
                    offset: added.end,
                    end: held.end,
                    kind: held.kind,
                });
            }
        }
    }
    let mut added = added.clone();
    added.kind = if state::write_lock(added.kind) { 2 } else { 1 };
    ranges.push(added);
    ranges.sort_by_key(|r| r.offset);
    let mut result: Vec<LockRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(last) = result.last_mut()
            && last.end == range.offset
            && last.kind == range.kind
        {
            last.end = range.end;
        } else {
            result.push(range);
        }
    }
    result
}
