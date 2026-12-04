use super::{Capture, age};
use crate::{
    replay_log::ReplayLog,
    server::Config,
    state::{OwnerKey, State},
    wire::*,
};
use contracts::state::MAX_STATE_BYTES;
use std::net::IpAddr;

pub(super) struct Writer {
    bytes: Option<Vec<u8>>,
    pub(super) length: usize,
}
impl Writer {
    pub(super) fn count() -> Self {
        Self {
            bytes: None,
            length: 0,
        }
    }
    pub(super) fn allocated(capacity: usize) -> Self {
        Self {
            bytes: Some(Vec::with_capacity(capacity)),
            length: 0,
        }
    }
    pub(super) fn into_bytes(self) -> Result<Vec<u8>> {
        self.bytes.ok_or(NfsError(SERVERFAULT))
    }
    fn fixed(&mut self, bytes: &[u8]) -> Result<()> {
        let length = self
            .length
            .checked_add(bytes.len())
            .filter(|n| *n <= MAX_STATE_BYTES - 32)
            .ok_or(NfsError(RESOURCE))?;
        if let Some(out) = &mut self.bytes {
            out.extend_from_slice(bytes);
        }
        self.length = length;
        Ok(())
    }
    fn u32(&mut self, n: u32) -> Result<()> {
        self.fixed(&n.to_be_bytes())
    }
    fn u64(&mut self, n: u64) -> Result<()> {
        self.fixed(&n.to_be_bytes())
    }
    fn bool(&mut self, b: bool) -> Result<()> {
        self.u32(u32::from(b))
    }
    fn len_u32(&mut self, len: usize) -> Result<()> {
        let wire = u32::try_from(len).map_err(|_| NfsError(RESOURCE))?;
        self.u32(wire)
    }
    fn opaque(&mut self, bytes: &[u8], max: usize) -> Result<()> {
        if bytes.len() > max {
            return Err(NfsError(RESOURCE));
        }
        self.len_u32(bytes.len())?;
        self.fixed(bytes)?;
        self.fixed(&[0; 3][..(4 - bytes.len() % 4) % 4])
    }
}

pub(super) fn serialize(
    out: &mut Writer,
    state: &State,
    replays: &ReplayLog,
    config: &Config,
    time: &Capture,
    id: [u8; 16],
    control: &[u8],
) -> Result<()> {
    out.fixed(model::binary::Magic::NfsHandoff.as_bytes())?;
    out.fixed(&state.export)?;
    out.fixed(&id)?;
    out.u64(time.wall)?;
    out.fixed(&config.policy_digest())?;
    out.opaque(control, 128 + 2048 * 32 + 256)?;
    out.fixed(&state.verifier)?;
    out.u64(state.lease.as_millis() as u64)?;
    out.u64(
        state
            .grace_until
            .saturating_duration_since(time.instant)
            .as_millis() as u64,
    )?;
    out.u32(state.next_client)?;
    out.u64(state.next_token)?;
    for identities in [&state.recovery, &state.confirmed] {
        out.len_u32(identities.len())?;
        for identity in identities {
            out.fixed(identity)?;
        }
    }
    out.len_u32(state.clients.len())?;
    for (id, client) in &state.clients {
        out.u64(*id)?;
        out.fixed(&client.identity)?;
        out.fixed(&client.owner_identity)?;
        out.fixed(&client.confirm)?;
        out.u32(client.uid)?;
        out.bool(client.confirmed)?;
        out.u64(age(time.instant, client.touched))?;
    }
    out.len_u32(state.owners.len())?;
    let keys: Vec<_> = state.owners.keys().collect();
    for (key, owner) in &state.owners {
        out.u32(key.kind as u32)?;
        out.u64(key.client)?;
        out.u32(key.uid)?;
        out.opaque(&key.name, 1024)?;
        out.bool(owner.confirmed)?;
        out.u64(age(time.instant, owner.touched))?;
        out.bool(owner.cached.is_some())?;
        if let Some(cached) = &owner.cached {
            out.u32(cached.sequence)?;
            out.fixed(&cached.digest)?;
            out.u32(cached.status)?;
            out.opaque(&cached.payload, 4096)?;
            out.bool(cached.current.is_some())?;
            if let Some((inode, generation)) = cached.current {
                out.u64(inode)?;
                out.u64(generation)?;
            }
            out.bool(cached.token.is_some())?;
            if let Some(token) = cached.token {
                out.u64(token)?;
            }
        }
    }
    let index = |key: &OwnerKey| {
        keys.binary_search_by(|candidate| (*candidate).cmp(key))
            .map_err(|_| NfsError(SERVERFAULT))
            .and_then(|i| u32::try_from(i).map_err(|_| NfsError(RESOURCE)))
    };
    out.len_u32(state.opens.len())?;
    for (token, open) in &state.opens {
        out.u64(*token)?;
        out.u64(open.inode)?;
        out.u64(open.generation)?;
        out.u32(index(&open.owner)?)?;
        out.u32(open.access)?;
        out.u32(open.deny)?;
        out.u32(open.sequence)?;
        out.bool(open.confirmed)?;
    }
    out.len_u32(state.locks.len())?;
    for (token, lock) in &state.locks {
        out.u64(*token)?;
        out.u64(lock.inode)?;
        out.u32(index(&lock.owner)?)?;
        out.u64(lock.open_token)?;
        out.u32(lock.sequence)?;
        out.len_u32(lock.ranges.len())?;
        for range in &lock.ranges {
            out.u64(range.offset)?;
            out.u64(range.end)?;
            out.u32(range.kind)?;
        }
    }
    if replays.bytes() > config.max_replay_bytes {
        return Err(NfsError(RESOURCE));
    }
    out.len_u32(replays.entries().len())?;
    for replay in replays.entries() {
        match replay.peer {
            IpAddr::V4(ip) => {
                out.u32(4)?;
                out.fixed(&ip.octets())?;
            }
            IpAddr::V6(ip) => {
                out.u32(6)?;
                out.fixed(&ip.octets())?;
            }
        }
        out.fixed(&replay.digest)?;
        out.opaque(&replay.response, config.max_reply_bytes + 24)?;
    }
    Ok(())
}
