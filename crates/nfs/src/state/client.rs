//! NFSv4 client identity registration, confirmation, reboot revocation, and lease renewal.

use super::{Client, OwnerKey, State};
use crate::{filesystem::FileSystem, wire::*};
use std::time::Instant;

impl State {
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
        if let Some((&id, client)) = self
            .clients
            .iter_mut()
            .find(|(_, c)| c.identity == identity)
        {
            let now = Instant::now();
            client.touched = now;
            let confirm = client.confirm;
            self.index_client_deadline(id, now);
            return Ok((id, confirm));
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
        let now = Instant::now();
        self.clients.insert(
            id,
            Client {
                identity,
                owner_identity,
                confirm,
                uid,
                confirmed: false,
                touched: now,
            },
        );
        self.index_client_deadline(id, now);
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
        let now = Instant::now();
        client.touched = now;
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
        if let Err(error) = self
            .persist()
            .and_then(|()| self.persistence.put_client_record(identity, id))
        {
            self.confirmed = before;
            if let Some(client) = self.clients.get_mut(&id) {
                client.confirmed = was_confirmed;
            }
            self.mark_fenced();
            return Err(error);
        }
        self.index_client_deadline(id, now);
        // A different client verifier with the same owner denotes a client reboot.
        // Revoke its old state only after the replacement identity is persistent.
        for (old, old_identity) in replaced {
            self.clients.remove(&old);
            self.remove_client_deadline(old);
            self.locks.retain(|_, lock| lock.owner.client != old);
            self.owners.retain(|owner, _| owner.client != old);
            self.close_client_opens(old, fs)?;
            let _ = self.persistence.remove_client_lease(old_identity, old);
        }
        self.clients
            .get_mut(&id)
            .ok_or(NfsError(STALE_CLIENTID))?
            .confirmed = true;
        let ttl = model::time::now_secs().saturating_add(self.lease.as_secs().max(1));
        let _ = self.persistence.put_client_lease(identity, id, ttl);
        Ok(())
    }

    pub fn client(&mut self, id: u64) -> Result<()> {
        self.client_epoch(id)?;
        let client = self.clients.get_mut(&id).ok_or(NfsError(EXPIRED))?;
        if !client.confirmed {
            return Err(NfsError(STALE_CLIENTID));
        }
        let now = Instant::now();
        client.touched = now;
        self.index_client_deadline(id, now);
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
}
