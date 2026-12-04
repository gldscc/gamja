//! Small, immutable routing snapshots shared by the protocol adapters.
use model::{Error, Result};
use serde::{Deserialize, Serialize};

const MAX_SHARD_SLOTS: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ShardId(pub u32);

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct OwnerEpoch(pub u64);

/// A fully constructed active map. Callers publish replacements as whole snapshots.
pub struct OwnerMap<T> {
    epoch: u64,
    owners: Box<[Option<T>]>,
}

impl<T> OwnerMap<T> {
    pub fn new(epoch: u64, entries: impl IntoIterator<Item = (ShardId, T)>) -> Result<Self> {
        if epoch == 0 {
            return Err(Error::InvalidArgument(
                "routing epoch must be nonzero".into(),
            ));
        }
        let mut owners = Vec::new();
        for (shard, owner) in entries {
            let slot = shard.0 as usize;
            if slot >= MAX_SHARD_SLOTS {
                return Err(Error::InvalidArgument(
                    "shard ID exceeds routing table limit".into(),
                ));
            }
            if slot >= owners.len() {
                owners.resize_with(slot + 1, || None);
            }
            if owners[slot].replace(owner).is_some() {
                return Err(Error::InvalidArgument("duplicate shard route".into()));
            }
        }
        if owners.is_empty() {
            return Err(Error::InvalidArgument("routing map is empty".into()));
        }
        Ok(Self {
            epoch,
            owners: owners.into_boxed_slice(),
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn get(&self, shard: ShardId) -> Option<&T> {
        self.owners.get(shard.0 as usize)?.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_slots_never_resolve_to_a_different_owner() {
        let map = OwnerMap::new(2, [(ShardId(7), "east"), (ShardId(1), "west")]).unwrap();
        assert_eq!(map.epoch(), 2);
        assert_eq!(map.get(ShardId(1)), Some(&"west"));
        assert_eq!(map.get(ShardId(4)), None);
        assert_eq!(map.get(ShardId(u32::MAX)), None);
        assert!(OwnerMap::new(2, [(ShardId(1), 0), (ShardId(1), 1)]).is_err());
        assert!(OwnerMap::new(2, [(ShardId(u32::MAX), 0)]).is_err());
    }
}
