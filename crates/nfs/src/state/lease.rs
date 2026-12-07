//! Lease expiration, recovery grace-window retirement, and in-flight WRITE client pinning.

use super::{ServingLifecycle, State, WritePins};
use crate::{filesystem::FileSystem, wire::*};
use std::{collections::BTreeSet, time::Instant};

impl State {
    pub(super) fn close_client_opens(&mut self, client: u64, fs: &dyn FileSystem) -> Result<()> {
        let tokens: Vec<_> = self
            .opens
            .iter()
            .filter(|(_, open)| open.owner.client == client)
            .map(|(token, _)| *token)
            .collect();
        for token in tokens {
            if let Some(open) = self.opens.remove(&token) {
                fs.close(open.inode)?;
            }
        }
        Ok(())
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
            self.close_client_opens(client, fs)?;
            self.locks.retain(|_, l| l.owner.client != client);
            self.owners.retain(|k, _| k.client != client);
            if let Some(client) = self.clients.remove(&client) {
                self.confirmed.remove(&client.identity);
                self.recovery.remove(&client.identity);
                self.persist()?;
                let _ = self.persistence.remove_client_lease(client.identity);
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

    pub(super) fn expiry_due(&self, now: Instant) -> bool {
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
            self.lifecycle = ServingLifecycle::Fenced;
        }
    }
}
