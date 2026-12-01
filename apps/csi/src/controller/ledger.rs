//! Durable, bounded CSI intent log. Only the controller opens this database.
use crate::config::Route;
use kv::{Database, TableDefinition};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{io, path::Path, sync::Arc};
use volume::{Limits, Store, device::Group};

const NAMESPACE: &[u8] = b"block-csi/v1";
const RECORDS: TableDefinition<&str, &[u8]> = TableDefinition::new("csi-v1");
const STATE_CAPACITY_BYTES: u64 = 64 * 1024 * 1024;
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
        let store = open_or_create_store(path)?;
        let database = Database::raw(store, NAMESPACE)?;
        let transaction = database.begin_write()?;
        {
            let mut table = transaction.open_table(RECORDS)?;
            let existing = table.get("cluster")?.map(|entry| entry.value() == cluster);
            match existing {
                Some(false) => {
                    return Err(Error::Conflict(
                        "CSI state belongs to another cluster".into(),
                    ));
                }
                None => {
                    table.insert("cluster", cluster.as_slice())?;
                }
                _ => {}
            }
        }
        transaction.commit()?;
        Ok(Self(database))
    }

    pub fn find(&self, id: &str) -> Result<Option<Volume>> {
        let transaction = self.0.begin_read()?;
        let table = transaction.open_table(RECORDS)?;
        let key = format!("volume/{id}");
        table
            .get(key.as_str())?
            .map(|entry| serde_json::from_slice(entry.value()).map_err(backend))
            .transpose()
    }

    pub fn save(&self, record: &Volume) -> Result<()> {
        let key = format!("volume/{}", record.id);
        let bytes = serde_json::to_vec(record).map_err(backend)?;
        let transaction = self.0.begin_write()?;
        transaction
            .open_table(RECORDS)?
            .insert(key.as_str(), bytes.as_slice())?;
        transaction.commit()
    }

    pub fn publish_relocation(
        &self,
        record: &Volume,
        lane: usize,
        owner: placement::PublishedOwner,
    ) -> Result<()> {
        let key = format!("volume/{}", record.id);
        let witness_key = format!("published-owner/{}/{lane}", record.id);
        let lane_route = record
            .routes
            .get(lane)
            .ok_or(Error::InvalidArgument("CSI relocation lane out of range"))?;
        let route = serde_json::to_vec(lane_route).map_err(backend)?;
        let witness = owner.encode(&route);
        let bytes = serde_json::to_vec(record).map_err(backend)?;
        let tx = self.0.begin_write()?;
        {
            let mut table = tx.open_table(RECORDS)?;
            table.insert(witness_key.as_str(), witness.as_slice())?;
            table.insert(key.as_str(), bytes.as_slice())?;
        }
        tx.commit()
    }

    pub fn visit(&self, mut visit: impl FnMut(Volume) -> Result<()>) -> Result<usize> {
        let transaction = self.0.begin_read()?;
        let table = transaction.open_table(RECORDS)?;
        let mut count = 0;
        for entry in table.range("volume/".."volume0")? {
            let (_, value) = entry?;
            count += 1;
            if count > MAX_VOLUMES {
                return Err(Error::Corruption(
                    "CSI ledger exceeds its declared bound".into(),
                ));
            }
            let record: Volume = serde_json::from_slice(value.value()).map_err(backend)?;
            for (lane, route) in record.routes.iter().enumerate() {
                let witness = format!("published-owner/{}/{lane}", record.id);
                if let Some(bytes) = table.get(witness.as_str())? {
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

fn open_or_create_store(path: &Path) -> Result<Arc<Store>> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        && !parent.is_dir()
    {
        std::fs::create_dir_all(parent)?;
    }
    let group = match Group::open(&[path.to_path_buf()]) {
        Ok(group) => group,
        Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
            match Group::create_image(path, STATE_CAPACITY_BYTES) {
                Ok(group) => group,
                Err(Error::Io(create_error))
                    if create_error.kind() == io::ErrorKind::AlreadyExists =>
                {
                    Group::open(&[path.to_path_buf()])?
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    Ok(Arc::new(Store::new(group, Limits::default())?))
}

fn backend(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Backend(Box::new(error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_creates_parent_persists_cluster_and_rejects_foreign_or_corrupt_state() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state = dir.path().join("nested").join("controller.img");
        let cluster = [7; 16];
        let ledger = Ledger::open(&state, &cluster)?;
        assert_eq!(ledger.visit(|_| Ok(()))?, 0);
        drop(ledger);

        assert!(matches!(
            Ledger::open(&state, &[8; 16]),
            Err(Error::Conflict(_))
        ));
        let reopened = Ledger::open(&state, &cluster)?;
        assert_eq!(reopened.visit(|_| Ok(()))?, 0);
        drop(reopened);

        let corrupt = dir.path().join("corrupt.img");
        std::fs::write(&corrupt, b"not a volume store image")?;
        assert!(matches!(
            Ledger::open(&corrupt, &cluster),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
