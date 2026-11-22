//! Format shared by existing durable route publishers. A witness and its exact
//! route bytes are installed atomically after the owner's fence/copy proof.
use contracts::{StateCondition, StateMutation, StateStore};
use model::{ChunkId, Error, Result};

const PREFIX: &str = "published-owner/";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedOwner {
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub epoch: u64,
}

impl PublishedOwner {
    pub fn new(source: [u8; 16], epoch: u64, destination: [u8; 16]) -> Result<Self> {
        if source == [0; 16] || destination == [0; 16] || epoch == 0 {
            return Err(Error::InvalidArgument("invalid owner publication"));
        }
        Ok(Self {
            source,
            destination,
            epoch: epoch
                .checked_add(1)
                .ok_or(Error::InvalidArgument("owner epoch exhausted"))?,
        })
    }

    pub fn encode(self, route: &[u8]) -> [u8; 73] {
        let mut record = [0; 73];
        record[0] = 1;
        record[1..17].copy_from_slice(&self.source);
        record[17..33].copy_from_slice(&self.destination);
        record[33..41].copy_from_slice(&self.epoch.to_be_bytes());
        record[41..].copy_from_slice(&ChunkId::from_bytes(route).0);
        record
    }

    pub fn decode(route: &[u8], record: &[u8]) -> Result<Self> {
        let invalid =
            || Error::Corruption("owner publication differs from its durable route".into());
        if record.len() != 73 || record[0] != 1 || record[41..] != ChunkId::from_bytes(route).0 {
            return Err(invalid());
        }
        let source = record[1..17].try_into().expect("validated witness");
        let destination = record[17..33].try_into().expect("validated witness");
        let epoch = u64::from_be_bytes(record[33..41].try_into().expect("validated witness"));
        if source == [0; 16] || destination == [0; 16] || epoch <= 1 {
            return Err(invalid());
        }
        Ok(Self {
            source,
            destination,
            epoch,
        })
    }
}

fn witness_key(route_key: &str) -> String {
    format!("{PREFIX}{route_key}")
}

pub fn read_publication(
    load: &dyn Fn(&str) -> Result<Option<contracts::StateValue>>,
    route_key: &str,
    route: Option<&[u8]>,
) -> Result<Option<PublishedOwner>> {
    load(&witness_key(route_key))?
        .map(|value| {
            let route = route.ok_or_else(|| {
                Error::Corruption("owner publication has no durable route".into())
            })?;
            PublishedOwner::decode(route, &value)
        })
        .transpose()
}

/// Caller must first verify the protocol-specific copy, identity and fence.
/// Route CAS and witness are one commit; no new in-memory route can precede it.
pub fn publish_owner(
    records: &dyn StateStore,
    route_key: String,
    condition: StateCondition,
    witness_condition: StateCondition,
    route: Vec<u8>,
    owner: PublishedOwner,
) -> Result<()> {
    let witness = owner.encode(&route);
    records.apply(&[
        StateMutation {
            key: witness_key(&route_key),
            condition: witness_condition,
            value: Some(witness.to_vec()),
        },
        StateMutation {
            key: route_key,
            condition,
            value: Some(route),
        },
    ])
}
