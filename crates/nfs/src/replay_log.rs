//! Completed responses in FIFO order, with one byte ledger for live and restored entries.
use std::{collections::VecDeque, net::IpAddr};

pub(crate) const MAX_REPLAY_ENTRIES: usize = 128;

pub(crate) struct Replay {
    pub(crate) peer: IpAddr,
    pub(crate) digest: [u8; 32],
    pub(crate) response: Vec<u8>,
}

pub(crate) struct ReplayLog {
    entries: VecDeque<Replay>,
    bytes: usize,
    max_bytes: usize,
}

impl ReplayLog {
    pub(crate) fn new(max_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
            max_bytes,
        }
    }

    pub(crate) fn entries(&self) -> &VecDeque<Replay> {
        &self.entries
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    fn can_append(&self, bytes: usize) -> bool {
        self.entries.len() < MAX_REPLAY_ENTRIES && bytes <= self.max_bytes - self.bytes
    }

    fn append(&mut self, peer: IpAddr, digest: [u8; 32], response: &[u8]) {
        self.entries.push_back(Replay {
            peer,
            digest,
            response: response.to_vec(),
        });
        self.bytes += response.len();
    }

    /// A handoff must restore the entire log and must never discard a serialized reply.
    pub(crate) fn restore(&mut self, peer: IpAddr, digest: [u8; 32], response: &[u8]) -> bool {
        if !self.can_append(response.len()) {
            return false;
        }
        self.append(peer, digest, response);
        true
    }

    pub(crate) fn remember(&mut self, peer: IpAddr, digest: [u8; 32], response: &[u8]) {
        // A reply that cannot fit in an empty log must not evict replayable writes.
        if response.len() > self.max_bytes {
            return;
        }
        while !self.can_append(response.len()) {
            let entry = self
                .entries
                .pop_front()
                .expect("unavailable capacity in a nonempty log");
            self.bytes -= entry.response.len();
        }
        self.append(peer, digest, response);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_and_live_insertion_share_budget_but_only_live_insertion_evicts() {
        let peer = IpAddr::from([127, 0, 0, 1]);
        let mut log = ReplayLog::new(6);
        assert!(log.restore(peer, [1; 32], b"one"));
        assert!(log.restore(peer, [2; 32], b"two"));
        assert!(!log.restore(peer, [3; 32], b"3"));
        log.remember(peer, [4; 32], b"too large");
        assert_eq!(log.bytes(), 6);
        assert_eq!(log.entries().len(), 2);
        log.remember(peer, [3; 32], b"3");
        assert_eq!(log.bytes(), 4);
        assert_eq!(
            log.entries()
                .iter()
                .map(|r| r.digest[0])
                .collect::<Vec<_>>(),
            [2, 3]
        );
    }
}
