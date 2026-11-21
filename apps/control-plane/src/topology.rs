use model::{ChunkId, Error, Result};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::Serialize;
use std::path::Path;
use transport::control::{Placement, Request};

const OWNERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("owners");
const PLACEMENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("placements");
const CLAIMS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("claims");
const MAX_RECORDS: u64 = 65_536;

pub(super) struct Topology {
    db: Database,
    admin: [u8; 32],
}

impl Topology {
    pub(super) fn open(path: &Path, admin: &str) -> Result<Self> {
        if !path.is_absolute() {
            return Err(Error::InvalidArgument(
                "control state path must be absolute",
            ));
        }
        let db = Database::create(path).map_err(backend)?;
        let tx = db.begin_write().map_err(backend)?;
        tx.open_table(OWNERS).map_err(backend)?;
        tx.open_table(PLACEMENTS).map_err(backend)?;
        tx.open_table(CLAIMS).map_err(backend)?;
        tx.commit().map_err(backend)?;
        Ok(Self {
            db,
            admin: ChunkId::from_bytes(admin.as_bytes()).0,
        })
    }

    pub(super) fn handle(&self, request: Request) -> Result<()> {
        match request {
            Request::Probe => Ok(()),
            Request::Register { owner, admin } => {
                self.admin(&admin)?;
                owner.validate()?;
                let tx = self.db.begin_write().map_err(backend)?;
                insert(
                    &mut tx.open_table(OWNERS).map_err(backend)?,
                    &owner.pool,
                    &encode(&owner)?,
                )?;
                tx.commit().map_err(backend)
            }
            Request::Place { placement, admin } => {
                self.admin(&admin)?;
                placement.validate()?;
                let tx = self.db.begin_write().map_err(backend)?;
                {
                    let owners = tx.open_table(OWNERS).map_err(backend)?;
                    let pool = placement.owner.pool.as_slice();
                    if owners
                        .get(pool)
                        .map_err(backend)?
                        .as_ref()
                        .map(|entry| entry.value())
                        != Some(encode(&placement.owner)?.as_slice())
                    {
                        return Err(Error::Conflict(
                            "place a registered owner with its exact binding".into(),
                        ));
                    }
                }
                let key = placement_key(&placement);
                insert(
                    &mut tx.open_table(CLAIMS).map_err(backend)?,
                    &placement.owner.pool,
                    &key,
                )?;
                insert(
                    &mut tx.open_table(PLACEMENTS).map_err(backend)?,
                    &key,
                    &encode(&placement)?,
                )?;
                tx.commit().map_err(backend)
            }
            Request::Authorize { placement } => {
                placement.validate()?;
                let tx = self.db.begin_read().map_err(backend)?;
                let table = tx.open_table(PLACEMENTS).map_err(backend)?;
                if table
                    .get(placement_key(&placement).as_slice())
                    .map_err(backend)?
                    .as_ref()
                    .map(|entry| entry.value())
                    != Some(encode(&placement)?.as_slice())
                {
                    return Err(Error::Conflict(
                        "control plane has no matching approved placement".into(),
                    ));
                }
                Ok(())
            }
        }
    }

    fn admin(&self, token: &str) -> Result<()> {
        if !constant_time_eq::constant_time_eq_32(
            &self.admin,
            &ChunkId::from_bytes(token.as_bytes()).0,
        ) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

fn insert(table: &mut redb::Table<'_, &[u8], &[u8]>, key: &[u8], value: &[u8]) -> Result<()> {
    if let Some(saved) = table.get(key).map_err(backend)? {
        return if saved.value() == value {
            Ok(())
        } else {
            Err(Error::Conflict(
                "control topology binding already exists".into(),
            ))
        };
    }
    if table.len().map_err(backend)? >= MAX_RECORDS {
        return Err(Error::ResourceExhausted(
            "control topology record limit reached".into(),
        ));
    }
    table.insert(key, value).map_err(backend)?;
    Ok(())
}

fn placement_key(placement: &Placement) -> [u8; 28] {
    let mut key = [0; 28];
    key[..16].copy_from_slice(&placement.gateway_pool);
    key[16..24].copy_from_slice(&placement.owner.dataset.to_be_bytes());
    key[24..].copy_from_slice(&placement.shard.to_be_bytes());
    key
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(backend)
}

fn backend(error: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::Backend(Box::new(error))
}
