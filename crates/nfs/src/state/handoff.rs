//! Explicit planned transfer, distinct from crash recovery. No serde/unbounded lengths.
use super::{
    Cached, Client, Control, Lock, LockRange, Open, Owner, OwnerKey, State,
    persistence::Persistence,
};
use crate::{
    filesystem::{FileSystem, Kind},
    server::{Config, Replay},
    wire::*,
};
use contracts::state::MAX_STATE_BYTES;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffToken {
    pub export: [u8; 16],
    pub id: [u8; 16],
    pub digest: [u8; 32],
}
impl HandoffToken {
    pub fn encode(&self) -> [u8; 64] {
        let mut bytes = [0; 64];
        bytes[..16].copy_from_slice(&self.export);
        bytes[16..32].copy_from_slice(&self.id);
        bytes[32..].copy_from_slice(&self.digest);
        bytes
    }
    pub fn decode(bytes: &[u8]) -> std::io::Result<Self> {
        if bytes.len() != 64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "handoff token must contain64 bytes",
            ));
        }
        Ok(Self {
            export: bytes[..16].try_into().unwrap(),
            id: bytes[16..32].try_into().unwrap(),
            digest: bytes[32..].try_into().unwrap(),
        })
    }
}
struct Capture {
    instant: Instant,
    wall: u64,
}
struct Decoded {
    state: State,
    replays: VecDeque<Replay>,
    control: Vec<u8>,
}

impl State {
    pub(crate) fn freeze_snapshot(
        &mut self,
        replays: &VecDeque<Replay>,
        config: &Config,
    ) -> Result<HandoffToken> {
        if self.io_clients.iter().any(|client| *client != 0) {
            return Err(NfsError(DELAY));
        }
        self.next_expiry = None;
        if let Some(id) = self.frozen {
            let bytes = self
                .persistence
                .load_handoff(id)?
                .ok_or(NfsError(SERVERFAULT))?;
            if self.frozen_digest != Some(*blake3::hash(&bytes).as_bytes()) {
                return Err(NfsError(SERVERFAULT));
            }
            let current = self
                .persistence
                .load_control()?
                .ok_or(NfsError(SERVERFAULT))?;
            if current != self.control().encode()? {
                let control = Control::decode(&current, self.export)?;
                if control.owner != self.owner_instance
                    || control.epoch != self.epoch
                    || control.frozen.is_some()
                    || control.sequence >= self.handoff_sequence
                {
                    return Err(NfsError(STALE_CLIENTID));
                }
                self.persist()?;
            }
            self.fenced.set(false);
            return Ok(HandoffToken {
                export: self.export,
                id,
                digest: *blake3::hash(&bytes).as_bytes(),
            });
        }
        self.ensure_serving()?;
        let id = super::random()?;
        let sequence = self
            .handoff_sequence
            .checked_add(1)
            .ok_or(NfsError(RESOURCE))?;
        let mut control = self.control();
        control.sequence = sequence;
        control.frozen = Some(id);
        let control = control.encode()?;
        let capture = Capture {
            instant: Instant::now(),
            wall: wall()?,
        };
        let mut count = Writer::count();
        serialize(&mut count, self, replays, config, &capture, id, &control)?;
        let mut output = Writer::allocated(count.length + 32);
        serialize(&mut output, self, replays, config, &capture, id, &control)?;
        let mut bytes = output.bytes.unwrap();
        let checksum = blake3::hash(&bytes);
        bytes.extend_from_slice(checksum.as_bytes());
        self.handoff_sequence = sequence;
        self.frozen = Some(id);
        self.frozen_digest = Some(*blake3::hash(&bytes).as_bytes());
        self.persistence.save_handoff(id, &bytes)?;
        self.persist()?;
        Ok(HandoffToken {
            export: self.export,
            id,
            digest: *blake3::hash(&bytes).as_bytes(),
        })
    }
    pub(crate) fn cancel_handoff(&mut self) -> Result<()> {
        self.next_expiry = None;
        let current = self
            .persistence
            .load_control()?
            .ok_or(NfsError(SERVERFAULT))?;
        let control = Control::decode(&current, self.export)?;
        if control.owner != self.owner_instance
            || control.epoch != self.epoch
            || control.secret != self.secret
        {
            return Err(NfsError(STALE_CLIENTID));
        }
        if let Some(id) = control.frozen
            && self.frozen != Some(id)
        {
            return Err(NfsError(STALE_CLIENTID));
        }
        let stale_snapshot = self.frozen;
        self.handoff_sequence = control.sequence;
        self.frozen = None;
        self.frozen_digest = None;
        self.persist()?;
        self.fenced.set(false);
        if let Some(id) = stale_snapshot {
            let _ = self.persistence.remove_handoff(id);
        }
        Ok(())
    }
    pub(crate) fn export_snapshot(&self, token: &HandoffToken) -> Result<contracts::StateValue> {
        if token.export != self.export || self.frozen != Some(token.id) {
            return Err(NfsError(STALE_CLIENTID));
        }
        let bytes = self
            .persistence
            .load_handoff(token.id)?
            .ok_or(NfsError(NOENT))?;
        if blake3::hash(&bytes).as_bytes() != &token.digest {
            return Err(NfsError(SERVERFAULT));
        }
        Ok(bytes)
    }
    pub(crate) fn restore(
        persistence: Persistence,
        fs: &dyn FileSystem,
        config: &Config,
        token: &HandoffToken,
    ) -> Result<(Self, VecDeque<Replay>)> {
        let current = persistence
            .load_control()?
            .ok_or(NfsError(STALE_CLIENTID))?;
        let bytes = persistence.load_handoff(token.id)?.ok_or(NfsError(NOENT))?;
        let mut decoded = decode(persistence, fs.export_id(), config, token, &bytes)?;
        if current != decoded.control {
            return Err(NfsError(STALE_CLIENTID));
        }
        let mut opened = Vec::with_capacity(decoded.state.opens.len());
        for open in decoded.state.opens.values() {
            let attrs = match fs.getattr(open.inode) {
                Ok(attrs) => attrs,
                Err(error) => {
                    close_all(fs, &opened);
                    return Err(error);
                }
            };
            if attrs.generation != open.generation || attrs.kind != Kind::File {
                close_all(fs, &opened);
                return Err(NfsError(STALE));
            }
            if let Err(error) = fs.open(open.inode) {
                close_all(fs, &opened);
                return Err(error);
            }
            opened.push(open.inode);
        }
        decoded.state.owner_instance = match super::random() {
            Ok(id) if id != decoded.state.owner_instance => id,
            Ok(_) => {
                close_all(fs, &opened);
                return Err(NfsError(RESOURCE));
            }
            Err(error) => {
                close_all(fs, &opened);
                return Err(error);
            }
        };
        decoded.state.frozen = None;
        decoded.state.frozen_digest = None;
        if let Err(error) = decoded.state.persist() {
            close_all(fs, &opened);
            return Err(error);
        }
        let _ = decoded.state.persistence.remove_handoff(token.id);
        Ok((decoded.state, decoded.replays))
    }
    pub(crate) fn import(
        persistence: Persistence,
        export: [u8; 16],
        config: &Config,
        token: &HandoffToken,
        bytes: &[u8],
    ) -> Result<()> {
        let current = persistence.load_control()?;
        let decoded = decode(persistence, export, config, token, bytes)?;
        if current
            .as_ref()
            .is_some_and(|body| body != &decoded.control)
        {
            return Err(NfsError(STALE_CLIENTID));
        }
        decoded.state.persistence.save_handoff(token.id, bytes)?;
        if current.is_none() {
            decoded
                .state
                .persistence
                .replace_control(&decoded.control)?;
        }
        Ok(())
    }
}
fn close_all(fs: &dyn FileSystem, inodes: &[u64]) {
    for inode in inodes.iter().rev() {
        let _ = fs.close(*inode);
    }
}

struct Writer {
    bytes: Option<Vec<u8>>,
    length: usize,
}
impl Writer {
    fn count() -> Self {
        Self {
            bytes: None,
            length: 0,
        }
    }
    fn allocated(capacity: usize) -> Self {
        Self {
            bytes: Some(Vec::with_capacity(capacity)),
            length: 0,
        }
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
    fn opaque(&mut self, bytes: &[u8], max: usize) -> Result<()> {
        if bytes.len() > max {
            return Err(NfsError(RESOURCE));
        }
        self.u32(bytes.len() as u32)?;
        self.fixed(bytes)?;
        self.fixed(&[0; 3][..(4 - bytes.len() % 4) % 4])
    }
}
fn age(now: Instant, touched: Instant) -> u64 {
    let duration = now.saturating_duration_since(touched);
    u64::try_from(duration.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_add(u64::from(
            !duration.subsec_nanos().is_multiple_of(1_000_000),
        ))
}
fn wall() -> Result<u64> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| NfsError(SERVERFAULT))?
            .as_millis(),
    )
    .map_err(|_| NfsError(RESOURCE))
}
fn serialize(
    out: &mut Writer,
    state: &State,
    replays: &VecDeque<Replay>,
    config: &Config,
    time: &Capture,
    id: [u8; 16],
    control: &[u8],
) -> Result<()> {
    out.fixed(b"GAMJAH02")?;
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
        out.u32(identities.len() as u32)?;
        for identity in identities {
            out.fixed(identity)?;
        }
    }
    out.u32(state.clients.len() as u32)?;
    for (id, client) in &state.clients {
        out.u64(*id)?;
        out.fixed(&client.identity)?;
        out.fixed(&client.owner_identity)?;
        out.fixed(&client.confirm)?;
        out.u32(client.uid)?;
        out.bool(client.confirmed)?;
        out.u64(age(time.instant, client.touched))?;
    }
    out.u32(state.owners.len() as u32)?;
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
            .map(|i| i as u32)
            .map_err(|_| NfsError(SERVERFAULT))
    };
    out.u32(state.opens.len() as u32)?;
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
    out.u32(state.locks.len() as u32)?;
    for (token, lock) in &state.locks {
        out.u64(*token)?;
        out.u64(lock.inode)?;
        out.u32(index(&lock.owner)?)?;
        out.u64(lock.open_token)?;
        out.u32(lock.sequence)?;
        out.u32(lock.ranges.len() as u32)?;
        for range in &lock.ranges {
            out.u64(range.offset)?;
            out.u64(range.end)?;
            out.u32(range.kind)?;
        }
    }
    if replays.len() > 128
        || replays.iter().map(|r| r.response.len()).sum::<usize>() > config.max_replay_bytes
    {
        return Err(NfsError(RESOURCE));
    }
    out.u32(replays.len() as u32)?;
    for replay in replays {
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

fn count(input: &mut Decoder<'_>, max: usize, minimum: usize) -> Result<usize> {
    let n = input.u32()? as usize;
    if n > max
        || n.checked_mul(minimum)
            .is_none_or(|size| size > input.remaining())
    {
        return Err(NfsError(SERVERFAULT));
    }
    Ok(n)
}
fn identities(input: &mut Decoder<'_>) -> Result<BTreeSet<[u8; 32]>> {
    let n = count(input, 2048, 32)?;
    let mut set = BTreeSet::new();
    for _ in 0..n {
        if !set.insert(input.fixed(32)?.try_into().unwrap()) {
            return Err(NfsError(SERVERFAULT));
        }
    }
    Ok(set)
}
fn touched(now: Instant, age: u64, elapsed: u64, lease: Duration) -> Result<Instant> {
    let age = age
        .saturating_add(elapsed)
        .min((lease.as_millis() as u64).saturating_add(1000));
    now.checked_sub(Duration::from_millis(age))
        .ok_or(NfsError(SERVERFAULT))
}
fn decode(
    persistence: Persistence,
    export: [u8; 16],
    config: &Config,
    token: &HandoffToken,
    bytes: &[u8],
) -> Result<Decoded> {
    super::validate_limits(config.max_clients, config.max_states, config.lease)?;
    if bytes.len() < 32
        || bytes.len() > MAX_STATE_BYTES
        || token.export != export
        || blake3::hash(bytes).as_bytes() != &token.digest
        || blake3::hash(&bytes[..bytes.len() - 32]).as_bytes() != &bytes[bytes.len() - 32..]
    {
        return Err(NfsError(SERVERFAULT));
    }
    let mut input = Decoder::new(&bytes[..bytes.len() - 32]);
    if input.fixed(8)? != b"GAMJAH02" || input.fixed(16)? != export || input.fixed(16)? != token.id
    {
        return Err(NfsError(SERVERFAULT));
    }
    let created = input.u64()?;
    let elapsed = wall()?.checked_sub(created).ok_or(NfsError(SERVERFAULT))?;
    if input.fixed(32)? != config.policy_digest() {
        return Err(NfsError(INVAL));
    }
    let control_bytes = input.opaque(128 + 2048 * 32 + 256)?.to_vec();
    let control = Control::decode(&control_bytes, export)?;
    if control.frozen != Some(token.id) || control.epoch == 0 || control.owner == [0; 16] {
        return Err(NfsError(STALE_CLIENTID));
    }
    let verifier: [u8; 8] = input.fixed(8)?.try_into().unwrap();
    let mut expected = [0; 8];
    expected[..4].copy_from_slice(&control.epoch.to_be_bytes());
    expected[4..].copy_from_slice(&blake3::hash(&control.secret).as_bytes()[..4]);
    if verifier != expected || input.u64()? != config.lease.as_millis() as u64 {
        return Err(NfsError(SERVERFAULT));
    }
    let grace = input.u64()?.saturating_sub(elapsed);
    if grace > config.lease.as_millis() as u64 {
        return Err(NfsError(SERVERFAULT));
    }
    let next_client = input.u32()?;
    let next_token = input.u64()?;
    if next_client == 0 || next_token == 0 {
        return Err(NfsError(SERVERFAULT));
    }
    let recovery = identities(&mut input)?;
    let confirmed = identities(&mut input)?;
    let now = Instant::now();
    let grace_until = now
        .checked_add(Duration::from_millis(grace))
        .ok_or(NfsError(SERVERFAULT))?;
    let n = count(&mut input, config.max_clients, 96)?;
    let mut clients = BTreeMap::new();
    for _ in 0..n {
        let id = input.u64()?;
        let identity = input.fixed(32)?.try_into().unwrap();
        let owner_identity = input.fixed(32)?.try_into().unwrap();
        let confirm = input.fixed(8)?.try_into().unwrap();
        let uid = input.u32()?;
        let is_confirmed = input.bool()?;
        let time = touched(now, input.u64()?, elapsed, config.lease)?;
        if (id >> 32) as u32 != control.epoch
            || id as u32 >= next_client
            || id as u32 == 0
            || clients
                .insert(
                    id,
                    Client {
                        identity,
                        owner_identity,
                        confirm,
                        uid,
                        confirmed: is_confirmed,
                        touched: time,
                    },
                )
                .is_some()
        {
            return Err(NfsError(SERVERFAULT));
        }
    }
    let n = count(&mut input, config.max_states, 32)?;
    let mut owners = BTreeMap::new();
    let mut owner_keys = Vec::with_capacity(n);
    for _ in 0..n {
        let kind = input.u32()?;
        let client = input.u64()?;
        let uid = input.u32()?;
        let name = input.opaque(1024)?.to_vec();
        if kind > 1 || !clients.contains_key(&client) || (kind == 0 && name.is_empty()) {
            return Err(NfsError(SERVERFAULT));
        }
        let key = OwnerKey {
            kind: kind as u8,
            client,
            uid,
            name,
        };
        let is_confirmed = input.bool()?;
        let time = touched(now, input.u64()?, elapsed, config.lease)?;
        let cached = if input.bool()? {
            let sequence = input.u32()?;
            let digest = input.fixed(32)?.try_into().unwrap();
            let status = input.u32()?;
            let payload = input.opaque(4096)?.to_vec();
            let current = if input.bool()? {
                let inode = input.u64()?;
                let generation = input.u64()?;
                if inode == 0 || generation == 0 {
                    return Err(NfsError(SERVERFAULT));
                }
                Some((inode, generation))
            } else {
                None
            };
            let token = if input.bool()? {
                let token = input.u64()?;
                if token == 0 {
                    return Err(NfsError(SERVERFAULT));
                }
                Some(token)
            } else {
                None
            };
            Some(Cached {
                sequence,
                digest,
                status,
                payload,
                current,
                token,
            })
        } else {
            None
        };
        if owners
            .insert(
                key.clone(),
                Owner {
                    confirmed: is_confirmed,
                    cached,
                    touched: time,
                },
            )
            .is_some()
        {
            return Err(NfsError(SERVERFAULT));
        }
        owner_keys.push(key);
    }
    let owner = |index: u32, kind: u8| -> Result<OwnerKey> {
        let key = owner_keys
            .get(index as usize)
            .ok_or(NfsError(SERVERFAULT))?;
        if key.kind != kind || !clients[&key.client].confirmed {
            return Err(NfsError(SERVERFAULT));
        }
        Ok(key.clone())
    };
    let n = count(&mut input, config.max_states, 44)?;
    let mut opens = BTreeMap::new();
    for _ in 0..n {
        let token = input.u64()?;
        let inode = input.u64()?;
        let generation = input.u64()?;
        let owner = owner(input.u32()?, 0)?;
        let access = input.u32()?;
        let deny = input.u32()?;
        let sequence = input.u32()?;
        let is_confirmed = input.bool()?;
        if token == 0
            || inode == 0
            || generation == 0
            || access == 0
            || access & !3 != 0
            || deny & !3 != 0
            || opens
                .insert(
                    token,
                    Open {
                        inode,
                        generation,
                        owner,
                        access,
                        deny,
                        sequence,
                        confirmed: is_confirmed,
                    },
                )
                .is_some()
        {
            return Err(NfsError(SERVERFAULT));
        }
    }
    let n = count(&mut input, config.max_states, 36)?;
    let mut locks = BTreeMap::new();
    let mut ranges_total = 0;
    for _ in 0..n {
        let token = input.u64()?;
        let inode = input.u64()?;
        let owner = owner(input.u32()?, 1)?;
        let open_token = input.u64()?;
        let sequence = input.u32()?;
        let Some(open) = opens.get(&open_token) else {
            return Err(NfsError(SERVERFAULT));
        };
        if token == 0
            || opens.contains_key(&token)
            || open.inode != inode
            || open.owner.client != owner.client
            || open.owner.uid != owner.uid
        {
            return Err(NfsError(SERVERFAULT));
        }
        let n = count(&mut input, config.max_states - ranges_total, 20)?;
        ranges_total += n;
        let mut ranges = Vec::with_capacity(n);
        let mut previous = 0;
        for _ in 0..n {
            let offset = input.u64()?;
            let end = input.u64()?;
            let kind = input.u32()?;
            if offset >= end || !(1..=4).contains(&kind) || offset < previous {
                return Err(NfsError(SERVERFAULT));
            }
            previous = end;
            ranges.push(LockRange { offset, end, kind });
        }
        if locks
            .insert(
                token,
                Lock {
                    inode,
                    owner,
                    open_token,
                    sequence,
                    ranges,
                },
            )
            .is_some()
        {
            return Err(NfsError(SERVERFAULT));
        }
    }
    let n = count(&mut input, 128, 44)?;
    let mut replays = VecDeque::with_capacity(n);
    let mut replay_bytes = 0usize;
    for _ in 0..n {
        let peer = match input.u32()? {
            4 => IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(input.fixed(4)?).unwrap(),
            )),
            6 => IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(input.fixed(16)?).unwrap(),
            )),
            _ => return Err(NfsError(SERVERFAULT)),
        };
        let digest = input.fixed(32)?.try_into().unwrap();
        let response = input.opaque(config.max_reply_bytes + 24)?;
        replay_bytes = replay_bytes
            .checked_add(response.len())
            .filter(|n| *n <= config.max_replay_bytes)
            .ok_or(NfsError(RESOURCE))?;
        if response.len() < 20 || !config.allowed_peers.contains(&peer) {
            return Err(NfsError(SERVERFAULT));
        }
        replays.push_back(Replay {
            peer,
            digest,
            response: response.to_vec(),
        });
    }
    input.finish()?;
    let mut state = State {
        secret: control.secret,
        epoch: control.epoch,
        verifier,
        clients,
        owners,
        opens,
        locks,
        max_clients: config.max_clients,
        max_states: config.max_states,
        lease: config.lease,
        recovery,
        confirmed,
        grace_until,
        next_expiry: None,
        io_clients: [0; super::WRITE_PIN_SLOTS],
        #[cfg(test)]
        expiry_scans: 0,
        next_client,
        next_token,
        persistence,
        export,
        owner_instance: control.owner,
        handoff_sequence: control.sequence,
        frozen: Some(token.id),
        frozen_digest: Some(token.digest),
        fenced: std::cell::Cell::new(false),
    };
    if state.control().identities != control.identities {
        return Err(NfsError(SERVERFAULT));
    }
    let mut client_identities = BTreeSet::new();
    for (id, client) in &state.clients {
        let expected = blake3::keyed_hash(&state.secret, &id.to_be_bytes());
        if client.confirm != expected.as_bytes()[..8]
            || !client_identities.insert(client.identity)
            || (client.confirmed && !state.confirmed.contains(&client.identity))
        {
            return Err(NfsError(SERVERFAULT));
        }
    }
    let mut open_keys = BTreeSet::new();
    let all_opens: Vec<_> = state.opens.values().collect();
    for (i, open) in all_opens.iter().enumerate() {
        if !open_keys.insert((open.inode, &open.owner))
            || (open.confirmed && !state.owners[&open.owner].confirmed)
        {
            return Err(NfsError(SERVERFAULT));
        }
        for other in &all_opens[..i] {
            if other.inode == open.inode
                && (other.generation != open.generation
                    || (other.owner != open.owner
                        && ((other.access & open.deny) != 0 || (open.access & other.deny) != 0)))
            {
                return Err(NfsError(SERVERFAULT));
            }
        }
    }
    let mut lock_keys = BTreeSet::new();
    for lock in state.locks.values() {
        if !lock_keys.insert((lock.inode, &lock.owner)) || !state.opens[&lock.open_token].confirmed
        {
            return Err(NfsError(SERVERFAULT));
        }
        for range in &lock.ranges {
            if state
                .lock_conflict(lock.inode, &lock.owner, range)
                .is_some()
            {
                return Err(NfsError(SERVERFAULT));
            }
        }
    }
    let expired: BTreeSet<_> = state
        .clients
        .iter()
        .filter(|(_, client)| client.touched.elapsed() >= state.lease)
        .map(|(id, _)| *id)
        .collect();
    state
        .opens
        .retain(|_, open| !expired.contains(&open.owner.client));
    state
        .locks
        .retain(|_, lock| !expired.contains(&lock.owner.client));
    state.owners.retain(|key, _| !expired.contains(&key.client));
    for id in expired {
        if let Some(client) = state.clients.remove(&id) {
            state.confirmed.remove(&client.identity);
            state.recovery.remove(&client.identity);
        }
    }
    if !state.grace() {
        state.recovery.clear();
    }
    Ok(Decoded {
        state,
        replays,
        control: control_bytes,
    })
}
