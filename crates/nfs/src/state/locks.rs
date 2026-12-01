//! NFSv4 stateid tokens, owner sequence replay caching, and byte-range lock conflict detection.

use super::{Cached, Denied, LockRange, Owner, OwnerKey, State, write_lock};
use crate::wire::*;
use std::{collections::btree_map::Entry, time::Instant};

impl State {
    pub fn token(&mut self) -> Result<u64> {
        for _ in 0..16 {
            let number = self.next_token;
            self.next_token = number.checked_add(1).ok_or(NfsError(RESOURCE))?;
            let hash = blake3::keyed_hash(&self.secret, &number.to_be_bytes());
            let token = model::binary::read_u64_be(&hash.as_bytes()[..8])
                .map_err(|_| NfsError(SERVERFAULT))?;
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
        let mut cursor = model::binary::ByteCursor::new(&id.other);
        let epoch = cursor.read_u32_be().map_err(|_| NfsError(STALE_STATEID))?;
        if epoch != self.epoch {
            return Err(NfsError(STALE_STATEID));
        }
        cursor.read_u64_be().map_err(|_| NfsError(STALE_STATEID))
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
        let owner_count = self.owners.len();
        let owner = match self.owners.entry(key.clone()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                if owner_count >= self.max_states {
                    return Err(NfsError(RESOURCE));
                }
                entry.insert(Owner::default())
            }
        };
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
