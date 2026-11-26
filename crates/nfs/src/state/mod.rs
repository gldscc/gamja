//! Bounded lease state and durable restart identities. No inode/path catalog is cached here.
pub(crate) mod handoff;
pub(crate) mod persistence;
use crate::{filesystem::FileSystem, wire::*};
use contracts::StateStore;
pub use handoff::HandoffToken;
use std::{cell::Cell, sync::Arc};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::Path,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnerKey {
    pub kind: u8,
    pub client: u64,
    /// AUTH_SYS user ownership is independent of the machine-scoped clientid.
    pub uid: u32,
    pub name: Vec<u8>,
}
#[derive(Clone)]
pub struct Cached {
    pub sequence: u32,
    pub digest: [u8; 32],
    pub status: u32,
    pub payload: Vec<u8>,
    pub current: Option<(u64, u64)>,
    pub token: Option<u64>,
}
pub struct Owner {
    pub confirmed: bool,
    pub cached: Option<Cached>,
    pub touched: Instant,
}
impl Default for Owner {
    fn default() -> Self {
        Self {
            confirmed: false,
            cached: None,
            touched: Instant::now(),
        }
    }
}
pub struct Client {
    pub identity: [u8; 32],
    pub owner_identity: [u8; 32],
    pub confirm: [u8; 8],
    pub uid: u32,
    pub confirmed: bool,
    pub touched: Instant,
}
pub struct Open {
    pub inode: u64,
    pub generation: u64,
    pub owner: OwnerKey,
    pub access: u32,
    pub deny: u32,
    pub sequence: u32,
    pub confirmed: bool,
}
#[derive(Clone, Debug)]
pub struct LockRange {
    pub offset: u64,
    pub end: u64,
    pub kind: u32,
}
pub struct Lock {
    pub inode: u64,
    pub owner: OwnerKey,
    pub open_token: u64,
    pub sequence: u32,
    pub ranges: Vec<LockRange>,
}
#[derive(Clone, Debug)]
pub struct Denied {
    pub offset: u64,
    pub length: u64,
    pub kind: u32,
    pub client: u64,
    pub owner: Vec<u8>,
}

const INLINE_PIN_CLIENTS: usize = 4;

pub(crate) struct WritePins {
    inline: [u64; INLINE_PIN_CLIENTS],
    len: u8,
    extra: Vec<u64>,
}

impl WritePins {
    fn new() -> Self {
        Self {
            inline: [0; INLINE_PIN_CLIENTS],
            len: 0,
            extra: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn push_unique(&mut self, client: u64) -> bool {
        let inline_len = usize::from(self.len).min(INLINE_PIN_CLIENTS);
        if self.inline[..inline_len].contains(&client) || self.extra.contains(&client) {
            return false;
        }
        if (self.len as usize) < INLINE_PIN_CLIENTS {
            self.inline[self.len as usize] = client;
            self.len += 1;
        } else {
            self.extra.push(client);
        }
        true
    }

    fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        let inline_len = usize::from(self.len).min(INLINE_PIN_CLIENTS);
        self.inline[..inline_len]
            .iter()
            .copied()
            .chain(self.extra.iter().copied())
    }
}

pub struct State {
    pub secret: [u8; 32],
    pub epoch: u32,
    pub verifier: [u8; 8],
    pub clients: BTreeMap<u64, Client>,
    pub owners: BTreeMap<OwnerKey, Owner>,
    pub opens: BTreeMap<u64, Open>,
    pub locks: BTreeMap<u64, Lock>,
    pub max_clients: usize,
    pub max_states: usize,
    pub lease: Duration,
    recovery: BTreeSet<[u8; 32]>,
    confirmed: BTreeSet<[u8; 32]>,
    grace_until: Instant,
    // Advisory only: timestamps remain authoritative and this hint is never persisted.
    next_expiry: Option<Instant>,
    // Refcounted confirmed client pins across all WRITE operations in flight.
    io_clients: HashMap<u64, u32>,
    #[cfg(test)]
    expiry_scans: usize,
    next_client: u32,
    next_token: u64,
    persistence: persistence::Persistence,
    export: [u8; 16],
    owner_instance: [u8; 16],
    handoff_sequence: u64,
    frozen: Option<[u8; 16]>,
    frozen_digest: Option<[u8; 32]>,
    fenced: Cell<bool>,
}

impl State {
    pub fn load(
        path: &Path,
        export: [u8; 16],
        max_clients: usize,
        max_states: usize,
        lease: Duration,
    ) -> Result<Self> {
        Self::boot(
            persistence::Persistence::files(path)?,
            export,
            max_clients,
            max_states,
            lease,
        )
    }
    pub fn load_store(
        store: Arc<dyn StateStore>,
        export: [u8; 16],
        max_clients: usize,
        max_states: usize,
        lease: Duration,
    ) -> Result<Self> {
        Self::boot(
            persistence::Persistence::native(store, export),
            export,
            max_clients,
            max_states,
            lease,
        )
    }
    fn boot(
        persistence: persistence::Persistence,
        export: [u8; 16],
        max_clients: usize,
        max_states: usize,
        lease: Duration,
    ) -> Result<Self> {
        validate_limits(max_clients, max_states, lease)?;
        let record = persistence
            .load_control()?
            .map(|bytes| Control::decode(&bytes, export))
            .transpose()?;
        let stale_handoff = record.as_ref().and_then(|record| record.frozen);
        let (secret, epoch, recovery) = if let Some(record) = record {
            (
                record.secret,
                record.epoch.checked_add(1).ok_or(NfsError(RESOURCE))?,
                record.identities,
            )
        } else {
            (random()?, 1, BTreeSet::new())
        };
        let mut verifier = [0; 8];
        verifier[..4].copy_from_slice(&epoch.to_be_bytes());
        verifier[4..].copy_from_slice(&blake3::hash(&secret).as_bytes()[..4]);
        let grace_until = Instant::now()
            + if recovery.is_empty() {
                Duration::ZERO
            } else {
                lease
            };
        let state = Self {
            secret,
            epoch,
            verifier,
            clients: BTreeMap::new(),
            owners: BTreeMap::new(),
            opens: BTreeMap::new(),
            locks: BTreeMap::new(),
            max_clients,
            max_states,
            lease,
            recovery,
            confirmed: BTreeSet::new(),
            grace_until,
            next_expiry: None,
            io_clients: HashMap::new(),
            #[cfg(test)]
            expiry_scans: 0,
            next_client: 1,
            next_token: 1,
            persistence,
            export,
            owner_instance: random()?,
            handoff_sequence: 0,
            frozen: None,
            frozen_digest: None,
            fenced: Cell::new(false),
        };
        state.persist()?;
        if let Some(id) = stale_handoff {
            let _ = state.persistence.remove_handoff(id);
        }
        Ok(state)
    }
    fn control(&self) -> Control {
        Control {
            export: self.export,
            secret: self.secret,
            epoch: self.epoch,
            sequence: self.handoff_sequence,
            owner: self.owner_instance,
            frozen: self.frozen,
            identities: self.recovery.union(&self.confirmed).copied().collect(),
        }
    }
    fn persist(&self) -> Result<()> {
        let result = self.persistence.replace_control(&self.control().encode()?);
        if result.is_err() {
            self.fenced.set(true);
        }
        result
    }
    pub(crate) fn ensure_serving(&self) -> Result<()> {
        if self.fenced.get() {
            Err(NfsError(IO))
        } else if self.frozen.is_some() {
            Err(NfsError(DELAY))
        } else {
            Ok(())
        }
    }
    pub fn grace(&self) -> bool {
        Instant::now() < self.grace_until
    }
    pub fn reclaim_allowed(&self, client: u64) -> bool {
        self.clients
            .get(&client)
            .is_some_and(|c| self.recovery.contains(&c.identity))
    }

    pub fn expire(&mut self, fs: &dyn FileSystem) -> Result<()> {
        // Public callers may mutate the public state maps, so this entry always scans.
        self.next_expiry = None;
        #[cfg(test)]
        {
            self.expiry_scans += 1;
        }
        let started = Instant::now();
        let dead: Vec<_> = self
            .clients
            .iter()
            .filter(|(id, c)| {
                !self.io_clients.contains_key(id) && c.touched.elapsed() >= self.lease
            })
            .map(|(id, _)| *id)
            .collect();
        for client in dead {
            let tokens: Vec<_> = self
                .opens
                .iter()
                .filter(|(_, o)| o.owner.client == client)
                .map(|(t, _)| *t)
                .collect();
            for token in tokens {
                if let Some(open) = self.opens.remove(&token) {
                    fs.close(open.inode)?;
                }
            }
            self.locks.retain(|_, l| l.owner.client != client);
            self.owners.retain(|k, _| k.client != client);
            if let Some(client) = self.clients.remove(&client) {
                self.confirmed.remove(&client.identity);
                self.recovery.remove(&client.identity);
                self.persist()?;
            }
        }
        if !self.grace() && !self.recovery.is_empty() {
            self.recovery.clear();
            self.persist()?;
        }
        let active: BTreeSet<_> = self
            .opens
            .values()
            .map(|open| &open.owner)
            .chain(self.locks.values().map(|lock| &lock.owner))
            .collect();
        self.owners
            .retain(|key, owner| active.contains(key) || owner.touched.elapsed() < self.lease);
        // New clients/owners are touched after this scan, hence cannot expire before
        // started+lease. Renewals only make an existing hint early, never late.
        let mut next = started.checked_add(self.lease);
        for (id, client) in &self.clients {
            if self.io_clients.contains_key(id) {
                continue;
            }
            next = next
                .zip(client.touched.checked_add(self.lease))
                .map(|(a, b)| a.min(b));
        }
        for (key, owner) in &self.owners {
            if !active.contains(key) {
                next = next
                    .zip(owner.touched.checked_add(self.lease))
                    .map(|(a, b)| a.min(b));
            }
        }
        if !self.recovery.is_empty() {
            next = next.map(|time| time.min(self.grace_until));
        }
        self.next_expiry = next;
        Ok(())
    }

    /// Server-owned state uses monotonic touches and invalidates topology changes in sequence().
    /// A due hint or previous scan failure takes the unchanged authoritative expiration path.
    pub(crate) fn expire_if_due(&mut self, fs: &dyn FileSystem) -> Result<()> {
        if self.expiry_due(Instant::now()) {
            self.expire(fs)
        } else {
            Ok(())
        }
    }
    fn expiry_due(&self, now: Instant) -> bool {
        self.next_expiry.is_none_or(|deadline| now >= deadline)
    }

    #[cfg(test)]
    pub(crate) fn io_pin_count(&self) -> usize {
        self.io_clients.values().map(|&count| count as usize).sum()
    }
    pub(crate) fn pin_write_clients(
        &mut self,
        ids: impl Iterator<Item = StateId>,
    ) -> Option<WritePins> {
        let mut pins = WritePins::new();
        for id in ids {
            if id.anonymous() {
                return None;
            }
            let token = self.state_token(id).ok()?;
            let token = self.locks.get(&token).map_or(token, |lock| lock.open_token);
            let open = self.opens.get(&token)?;
            let client = open.owner.client;
            if client == 0
                || !open.confirmed
                || !self.clients.get(&client).is_some_and(|c| c.confirmed)
            {
                return None;
            }
            if pins.push_unique(client)
                && self
                    .io_clients
                    .get(&client)
                    .is_some_and(|&count| count == u32::MAX)
            {
                return None;
            }
        }
        if pins.is_empty() {
            return None;
        }
        for client in pins.iter() {
            *self.io_clients.entry(client).or_insert(0) += 1;
        }
        Some(pins)
    }
    pub(crate) fn unpin_write_clients(&mut self, pins: WritePins, failed: bool) {
        // A scan during I/O ignored these clients. Restore the earliest current deadline, without
        // turning every normal batch into a full expiry scan or undoing a concurrent renewal.
        for id in pins.iter() {
            let removed = match self.io_clients.entry(id) {
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    if *entry.get() <= 1 {
                        entry.remove();
                        true
                    } else {
                        *entry.get_mut() -= 1;
                        false
                    }
                }
                std::collections::hash_map::Entry::Vacant(_) => false,
            };
            if removed && let Some(client) = self.clients.get(&id) {
                self.next_expiry = self
                    .next_expiry
                    .zip(client.touched.checked_add(self.lease))
                    .map(|(hint, deadline)| hint.min(deadline));
            }
        }
        if failed {
            self.fenced.set(true);
        }
    }

    pub fn set_client(
        &mut self,
        name: &[u8],
        verifier: [u8; 8],
        uid: u32,
    ) -> Result<(u64, [u8; 8])> {
        let mut hash = blake3::Hasher::new();
        hash.update(&uid.to_be_bytes());
        hash.update(&verifier);
        hash.update(name);
        let identity = *hash.finalize().as_bytes();
        let mut owner_hash = blake3::Hasher::new();
        owner_hash.update(&uid.to_be_bytes());
        owner_hash.update(name);
        let owner_identity = *owner_hash.finalize().as_bytes();
        if let Some((id, client)) = self
            .clients
            .iter_mut()
            .find(|(_, c)| c.identity == identity)
        {
            client.touched = Instant::now();
            return Ok((*id, client.confirm));
        }
        if self.clients.len() >= self.max_clients {
            return Err(NfsError(RESOURCE));
        }
        let next = self.next_client;
        self.next_client = next.checked_add(1).ok_or(NfsError(RESOURCE))?;
        let id = ((self.epoch as u64) << 32) | next as u64;
        let mut confirm = [0; 8];
        confirm
            .copy_from_slice(&blake3::keyed_hash(&self.secret, &id.to_be_bytes()).as_bytes()[..8]);
        self.clients.insert(
            id,
            Client {
                identity,
                owner_identity,
                confirm,
                uid,
                confirmed: false,
                touched: Instant::now(),
            },
        );
        Ok((id, confirm))
    }
    pub fn confirm(
        &mut self,
        id: u64,
        confirm: [u8; 8],
        uid: u32,
        fs: &dyn FileSystem,
    ) -> Result<()> {
        self.client_epoch(id)?;
        let client = self.clients.get_mut(&id).ok_or(NfsError(STALE_CLIENTID))?;
        if client.uid != uid || client.confirm != confirm {
            return Err(NfsError(STALE_CLIENTID));
        }
        let identity = client.identity;
        let owner_identity = client.owner_identity;
        let was_confirmed = client.confirmed;
        client.touched = Instant::now();
        let before = self.confirmed.clone();
        let replaced: Vec<_> = self
            .clients
            .iter()
            .filter(|(key, client)| **key != id && client.owner_identity == owner_identity)
            .map(|(key, client)| (*key, client.identity))
            .collect();
        for (_, identity) in &replaced {
            self.confirmed.remove(identity);
        }
        self.confirmed.insert(identity);
        if let Err(error) = self.persist() {
            self.confirmed = before;
            self.clients.get_mut(&id).unwrap().confirmed = was_confirmed;
            return Err(error);
        }
        // A different client verifier with the same owner denotes a client reboot.
        // Revoke its old state only after the replacement identity is persistent.
        for (old, _) in replaced {
            self.clients.remove(&old);
            self.locks.retain(|_, lock| lock.owner.client != old);
            self.owners.retain(|owner, _| owner.client != old);
            let tokens: Vec<_> = self
                .opens
                .iter()
                .filter(|(_, open)| open.owner.client == old)
                .map(|(token, _)| *token)
                .collect();
            for token in tokens {
                if let Some(open) = self.opens.remove(&token) {
                    fs.close(open.inode)?;
                }
            }
        }
        self.clients.get_mut(&id).unwrap().confirmed = true;
        Ok(())
    }
    pub fn client(&mut self, id: u64) -> Result<()> {
        self.client_epoch(id)?;
        let client = self.clients.get_mut(&id).ok_or(NfsError(EXPIRED))?;
        if !client.confirmed {
            return Err(NfsError(STALE_CLIENTID));
        }
        client.touched = Instant::now();
        Ok(())
    }
    pub fn renew(&mut self, id: u64, uid: u32) -> Result<()> {
        self.client_epoch(id)?;
        let client = self.clients.get(&id).ok_or(NfsError(EXPIRED))?;
        if !client.confirmed {
            return Err(NfsError(STALE_CLIENTID));
        }
        if client.uid != uid
            && !self
                .opens
                .values()
                .any(|open| open.owner.client == id && open.owner.uid == uid)
        {
            return Err(NfsError(ACCESS));
        }
        self.client(id)
    }
    pub fn check_owner(key: &OwnerKey, uid: u32) -> Result<()> {
        if key.uid != uid {
            return Err(NfsError(BAD_STATEID));
        }
        Ok(())
    }
    fn client_epoch(&self, id: u64) -> Result<()> {
        if (id >> 32) as u32 != self.epoch {
            Err(NfsError(STALE_CLIENTID))
        } else {
            Ok(())
        }
    }
    pub fn token(&mut self) -> Result<u64> {
        for _ in 0..16 {
            let number = self.next_token;
            self.next_token = number.checked_add(1).ok_or(NfsError(RESOURCE))?;
            let token = u64::from_be_bytes(
                blake3::keyed_hash(&self.secret, &number.to_be_bytes()).as_bytes()[..8]
                    .try_into()
                    .unwrap(),
            );
            if token != 0
                && !self.opens.contains_key(&token)
                && !self.locks.contains_key(&token)
                && !self.owners.values().any(|owner| {
                    owner
                        .cached
                        .as_ref()
                        .is_some_and(|cached| cached.token == Some(token))
                })
            {
                return Ok(token);
            }
        }
        Err(NfsError(RESOURCE))
    }
    pub fn stateid(&self, token: u64, sequence: u32) -> StateId {
        let mut other = [0; 12];
        other[..4].copy_from_slice(&self.epoch.to_be_bytes());
        other[4..].copy_from_slice(&token.to_be_bytes());
        StateId { sequence, other }
    }
    pub fn state_token(&self, id: StateId) -> Result<u64> {
        if u32::from_be_bytes(id.other[..4].try_into().unwrap()) != self.epoch {
            return Err(NfsError(STALE_STATEID));
        }
        Ok(u64::from_be_bytes(id.other[4..].try_into().unwrap()))
    }
    pub fn check_state_sequence(id: StateId, expected: u32) -> Result<()> {
        if id.sequence == expected {
            Ok(())
        } else if id.sequence < expected {
            Err(NfsError(OLD_STATEID))
        } else {
            Err(NfsError(BAD_STATEID))
        }
    }
    pub fn owner_for_token(&self, token: u64) -> Result<OwnerKey> {
        if let Some(open) = self.opens.get(&token) {
            return Ok(open.owner.clone());
        }
        if let Some(lock) = self.locks.get(&token) {
            return Ok(lock.owner.clone());
        }
        self.owners
            .iter()
            .find(|(_, owner)| {
                owner
                    .cached
                    .as_ref()
                    .is_some_and(|c| c.token == Some(token))
            })
            .map(|(key, _)| key.clone())
            .ok_or(NfsError(BAD_STATEID))
    }
    pub fn sequence(
        &mut self,
        key: &OwnerKey,
        sequence: u32,
        digest: [u8; 32],
    ) -> Result<Option<Cached>> {
        // CLOSE can strand an old lock owner without touching that owner's timestamp.
        // Every OPEN/CLOSE/LOCK/LOCKU mutation passes here before changing active owners.
        self.next_expiry = None;
        if !self.owners.contains_key(key) {
            if self.owners.len() >= self.max_states {
                return Err(NfsError(RESOURCE));
            }
            self.owners.insert(key.clone(), Owner::default());
        }
        let owner = self.owners.get_mut(key).unwrap();
        owner.touched = Instant::now();
        if let Some(cached) = &owner.cached {
            if sequence == cached.sequence {
                if cached.digest == digest {
                    return Ok(Some(cached.clone()));
                }
                return Err(NfsError(BAD_SEQID));
            }
            if sequence != cached.sequence.wrapping_add(1) {
                return Err(NfsError(BAD_SEQID));
            }
        }
        Ok(None)
    }
    pub fn cache(&mut self, key: &OwnerKey, cached: Cached) {
        if !matches!(
            cached.status,
            BAD_SEQID
                | STALE_CLIENTID
                | STALE_STATEID
                | BAD_STATEID
                | BADXDR
                | RESOURCE
                | NOFILEHANDLE
        ) && let Some(owner) = self.owners.get_mut(key)
        {
            owner.cached = Some(cached);
        }
    }
    pub fn lock_conflict(&self, inode: u64, key: &OwnerKey, range: &LockRange) -> Option<Denied> {
        self.locks
            .values()
            .filter(|lock| lock.inode == inode && lock.owner != *key)
            .find_map(|lock| {
                lock.ranges
                    .iter()
                    .find(|r| {
                        range.offset < r.end
                            && r.offset < range.end
                            && (write_lock(range.kind) || write_lock(r.kind))
                    })
                    .map(|r| Denied {
                        offset: r.offset,
                        length: if r.end == u64::MAX {
                            u64::MAX
                        } else {
                            r.end - r.offset
                        },
                        kind: r.kind,
                        client: lock.owner.client,
                        owner: lock.owner.name.clone(),
                    })
            })
    }
}
#[cfg(test)]
mod expiry_tests;
pub fn write_lock(kind: u32) -> bool {
    kind == 2 || kind == 4
}
pub fn range(offset: u64, length: u64, kind: u32) -> Result<LockRange> {
    if !(1..=4).contains(&kind) || length == 0 {
        return Err(NfsError(INVAL));
    }
    let end = if length == u64::MAX {
        u64::MAX
    } else {
        offset.checked_add(length).ok_or(NfsError(INVAL))?
    };
    if end <= offset {
        return Err(NfsError(INVAL));
    }
    Ok(LockRange { offset, end, kind })
}

fn validate_limits(clients: usize, states: usize, lease: Duration) -> Result<()> {
    if clients == 0 || clients > 1024 || states == 0 || states > 8192 || lease.is_zero() {
        Err(NfsError(INVAL))
    } else {
        Ok(())
    }
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| NfsError(SERVERFAULT))?;
    if bytes.iter().all(|b| *b == 0) {
        return Err(NfsError(RESOURCE));
    }
    Ok(bytes)
}
struct Control {
    export: [u8; 16],
    secret: [u8; 32],
    epoch: u32,
    sequence: u64,
    owner: [u8; 16],
    frozen: Option<[u8; 16]>,
    identities: BTreeSet<[u8; 32]>,
}

/// Carry the filehandle signing identity and boot epoch to an offline successor.
/// Existing client and lock state belongs to a planned handoff, not a cold move.
pub fn copy_cold_identity(
    source: Arc<dyn StateStore>,
    target: Arc<dyn StateStore>,
    export: [u8; 16],
) -> Result<()> {
    let source = persistence::Persistence::native(source, export);
    let target = persistence::Persistence::native(target, export);
    let incoming = source.load_control()?;
    let existing = target.load_control()?;
    let Some(incoming) = incoming else {
        return if existing.is_none() {
            Ok(())
        } else {
            Err(NfsError(STALE_CLIENTID))
        };
    };
    let mut control = Control::decode(&incoming, export)?;
    if control.frozen.is_some() {
        return Err(NfsError(DELAY));
    }
    control.identities.clear();
    control.sequence = 0;
    let record = control.encode()?;
    match existing {
        None => target.replace_control(&record),
        Some(existing) if existing.as_ref() == record => Ok(()),
        Some(_) => Err(NfsError(STALE_CLIENTID)),
    }
}

impl Control {
    fn encode(&self) -> Result<Vec<u8>> {
        if self.identities.len() > 2048 {
            return Err(NfsError(RESOURCE));
        }
        let mut out = Encoder::default();
        out.fixed(b"GAMJAN02");
        out.fixed(&self.export);
        out.fixed(&self.secret);
        out.u32(self.epoch);
        out.u64(self.sequence);
        out.fixed(&self.owner);
        out.bool(self.frozen.is_some());
        out.fixed(&self.frozen.unwrap_or([0; 16]));
        out.u32(self.identities.len() as u32);
        for identity in &self.identities {
            out.fixed(identity);
        }
        let sum = blake3::hash(&out.bytes);
        out.fixed(sum.as_bytes());
        Ok(out.bytes)
    }
    fn decode(bytes: &[u8], export: [u8; 16]) -> Result<Self> {
        if bytes.len() < 32
            || bytes.len() > 128 + 2048 * 32 + 256
            || blake3::hash(&bytes[..bytes.len() - 32]).as_bytes() != &bytes[bytes.len() - 32..]
        {
            return Err(NfsError(SERVERFAULT));
        }
        let mut input = Decoder::new(&bytes[..bytes.len() - 32]);
        let magic = input.fixed(8)?;
        if magic != b"GAMJAN01" && magic != b"GAMJAN02" {
            return Err(NfsError(SERVERFAULT));
        }
        if input.fixed(16)? != export {
            return Err(NfsError(SERVERFAULT));
        }
        let secret = input.fixed(32)?.try_into().unwrap();
        let epoch = input.u32()?;
        let (sequence, owner, frozen) = if magic == b"GAMJAN02" {
            let sequence = input.u64()?;
            let owner = input.fixed(16)?.try_into().unwrap();
            let present = input.bool()?;
            let token = input.fixed(16)?.try_into().unwrap();
            if !present && token != [0; 16] {
                return Err(NfsError(SERVERFAULT));
            }
            (sequence, owner, if present { Some(token) } else { None })
        } else {
            (0, [0; 16], None)
        };
        let count = input.u32()? as usize;
        if count > 2048 || count.checked_mul(32).is_none_or(|n| n > input.remaining()) {
            return Err(NfsError(SERVERFAULT));
        }
        let mut identities = BTreeSet::new();
        for _ in 0..count {
            if !identities.insert(input.fixed(32)?.try_into().unwrap()) {
                return Err(NfsError(SERVERFAULT));
            }
        }
        input.finish()?;
        Ok(Self {
            export,
            secret,
            epoch,
            sequence,
            owner,
            frozen,
            identities,
        })
    }
}

/// Check an owner-private saved transfer before deciding between warm resume and crash grace.
pub fn pending_handoff(
    store: Arc<dyn contracts::StateStore>,
    token: &HandoffToken,
) -> Result<bool> {
    let persistence = persistence::Persistence::native(store, token.export);
    let Some(control) = persistence.load_control()? else {
        return Err(NfsError(STALE_CLIENTID));
    };
    let control = Control::decode(&control, token.export)?;
    let Some(id) = control.frozen else {
        return Ok(false);
    };
    if id != token.id {
        return Err(NfsError(STALE_CLIENTID));
    }
    let bytes = persistence.load_handoff(id)?.ok_or(NfsError(SERVERFAULT))?;
    if blake3::hash(&bytes).as_bytes() != &token.digest {
        return Err(NfsError(SERVERFAULT));
    }
    Ok(true)
}

/// Recover a planned transfer token from the authoritative raw protocol records after host restart.
pub fn frozen_handoff(
    store: Arc<dyn contracts::StateStore>,
    export: [u8; 16],
) -> Result<Option<HandoffToken>> {
    let persistence = persistence::Persistence::native(store, export);
    let Some(bytes) = persistence.load_control()? else {
        return Ok(None);
    };
    let control = Control::decode(&bytes, export)?;
    let Some(id) = control.frozen else {
        return Ok(None);
    };
    let bytes = persistence.load_handoff(id)?.ok_or(NfsError(SERVERFAULT))?;
    Ok(Some(HandoffToken {
        export,
        id,
        digest: *blake3::hash(&bytes).as_bytes(),
    }))
}
