//! Durable, bounded CSI intent log. Only the controller opens this database.
use crate::config::Route;
use model::{Error, Result};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::path::Path;

const RECORDS: TableDefinition<&str, &[u8]> = TableDefinition::new("csi-v1");
pub(super) const MAX_VOLUMES: usize = 4096;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum Phase {
    Creating,
    Ready,
    Deleting,
    Deleted,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum Attachment {
    Detached,
    Attaching(String),
    Active(String),
    Revoking(String),
    Relocating {
        intent: super::control::LiveRelocation,
        fenced: bool,
    },
    MovingLane {
        request: super::control::LaneRelocation,
        phase: LanePhase,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) enum LanePhase {
    Preparing,
    Prepared,
    Cutover,
    Published,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Volume {
    pub name: String,
    pub id: String,
    pub bytes: u64,
    pub routes: [Route; 2],
    pub phase: Phase,
    pub generation: u64,
    pub attachment: Attachment,
}

pub(super) struct Ledger(Database);

impl Ledger {
    pub fn open(path: &Path, cluster: &[u8; 16]) -> Result<Self> {
        let database = Database::create(path).map_err(backend)?;
        let transaction = database.begin_write().map_err(backend)?;
        {
            let mut table = transaction.open_table(RECORDS).map_err(backend)?;
            let existing = table
                .get("cluster")
                .map_err(backend)?
                .map(|entry| entry.value() == cluster);
            match existing {
                Some(false) => {
                    return Err(Error::Conflict(
                        "CSI state belongs to another cluster".into(),
                    ));
                }
                None => {
                    table
                        .insert("cluster", cluster.as_slice())
                        .map_err(backend)?;
                }
                _ => {}
            }
        }
        transaction.commit().map_err(backend)?;
        Ok(Self(database))
    }

    pub fn find(&self, id: &str) -> Result<Option<Volume>> {
        let transaction = self.0.begin_read().map_err(backend)?;
        let table = transaction.open_table(RECORDS).map_err(backend)?;
        let key = format!("volume/{id}");
        table
            .get(key.as_str())
            .map_err(backend)?
            .map(|entry| serde_json::from_slice(entry.value()).map_err(backend))
            .transpose()
    }

    pub fn save(&self, record: &Volume) -> Result<()> {
        let key = format!("volume/{}", record.id);
        let bytes = serde_json::to_vec(record).map_err(backend)?;
        let transaction = self.0.begin_write().map_err(backend)?;
        transaction
            .open_table(RECORDS)
            .map_err(backend)?
            .insert(key.as_str(), bytes.as_slice())
            .map_err(backend)?;
        transaction.commit().map_err(backend)?;
        Ok(())
    }

    pub fn publish_relocation(
        &self,
        record: &Volume,
        lane: usize,
        owner: placement::PublishedOwner,
    ) -> Result<()> {
        let key = format!("volume/{}", record.id);
        let witness_key = format!("published-owner/{}/{lane}", record.id);
        let route = serde_json::to_vec(&record.routes[lane]).map_err(backend)?;
        let witness = owner.encode(&route);
        let bytes = serde_json::to_vec(record).map_err(backend)?;
        let tx = self.0.begin_write().map_err(backend)?;
        {
            let mut table = tx.open_table(RECORDS).map_err(backend)?;
            table
                .insert(witness_key.as_str(), witness.as_slice())
                .map_err(backend)?;
            table
                .insert(key.as_str(), bytes.as_slice())
                .map_err(backend)?;
        }
        tx.commit().map_err(backend)
    }

    pub fn visit(&self, mut visit: impl FnMut(Volume) -> Result<()>) -> Result<usize> {
        let transaction = self.0.begin_read().map_err(backend)?;
        let table = transaction.open_table(RECORDS).map_err(backend)?;
        let mut count = 0;
        for entry in table.range("volume/".."volume0").map_err(backend)? {
            let (_, value) = entry.map_err(backend)?;
            count += 1;
            if count > MAX_VOLUMES {
                return Err(Error::Corruption(
                    "CSI ledger exceeds its declared bound".into(),
                ));
            }
            let record: Volume = serde_json::from_slice(value.value()).map_err(backend)?;
            for (lane, route) in record.routes.iter().enumerate() {
                let witness = format!("published-owner/{}/{lane}", record.id);
                if let Some(bytes) = table.get(witness.as_str()).map_err(backend)? {
                    let route_bytes = serde_json::to_vec(route).map_err(backend)?;
                    let owner = placement::PublishedOwner::decode(&route_bytes, bytes.value())?;
                    if owner.destination != crate::config::identity(&route.pool)?
                        || owner.epoch != route.epoch
                    {
                        return Err(Error::Corruption(
                            "CSI route differs from the owner publication".into(),
                        ));
                    }
                }
            }
            visit(record)?;
        }
        Ok(count)
    }
}

fn backend(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Backend(Box::new(error))
}
