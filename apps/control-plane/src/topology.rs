use kv::{Database, Table, TableDefinition};
use model::{ChunkId, Error, Result};
use serde::Serialize;
use std::{io, path::Path, sync::Arc};
use transport::control::{Placement, Request};
use volume::{Limits, Store, device::Group};

const NAMESPACE: &[u8] = b"control-plane/v1";
const OWNERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("owners");
const PLACEMENTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("placements");
const CLAIMS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("claims");
const STATE_CAPACITY_BYTES: u64 = 64 * 1024 * 1024;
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
        let db = Database::raw(open_or_create_store(path)?, NAMESPACE)?;
        let tx = db.begin_write()?;
        tx.open_table(OWNERS)?;
        tx.open_table(PLACEMENTS)?;
        tx.open_table(CLAIMS)?;
        tx.commit()?;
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
                let tx = self.db.begin_write()?;
                insert(&mut tx.open_table(OWNERS)?, &owner.pool, &encode(&owner)?)?;
                tx.commit()
            }
            Request::Place { placement, admin } => {
                self.admin(&admin)?;
                placement.validate()?;
                let tx = self.db.begin_write()?;
                {
                    let owners = tx.open_table(OWNERS)?;
                    let pool = placement.owner.pool.as_slice();
                    if owners.get(pool)?.as_ref().map(|entry| entry.value())
                        != Some(encode(&placement.owner)?.as_slice())
                    {
                        return Err(Error::Conflict(
                            "place a registered owner with its exact binding".into(),
                        ));
                    }
                }
                let key = placement_key(&placement);
                insert(&mut tx.open_table(CLAIMS)?, &placement.owner.pool, &key)?;
                insert(&mut tx.open_table(PLACEMENTS)?, &key, &encode(&placement)?)?;
                tx.commit()
            }
            Request::Authorize { placement } => {
                placement.validate()?;
                let tx = self.db.begin_read()?;
                let table = tx.open_table(PLACEMENTS)?;
                if table
                    .get(placement_key(&placement).as_slice())?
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

fn insert(table: &mut Table<'_, '_, &[u8], &[u8]>, key: &[u8], value: &[u8]) -> Result<()> {
    insert_bounded(table, key, value, MAX_RECORDS)
}

fn insert_bounded(
    table: &mut Table<'_, '_, &[u8], &[u8]>,
    key: &[u8],
    value: &[u8],
    max_records: u64,
) -> Result<()> {
    if let Some(saved) = table.get(key)? {
        return if saved.value() == value {
            Ok(())
        } else {
            Err(Error::Conflict(
                "control topology binding already exists".into(),
            ))
        };
    }
    if table.len()? >= max_records {
        return Err(Error::ResourceExhausted(
            "control topology record limit reached".into(),
        ));
    }
    table.insert(key, value)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    use transport::control::Owner;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "gamja-topo-test-{}-{seq}-{name}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp test dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn sample_placement(pool: [u8; 16], shard: u32) -> Placement {
        Placement {
            gateway_pool: [0x11; 16],
            shard,
            owner: Owner {
                pool,
                address: "127.0.0.1:19100".parse().expect("valid address"),
                epoch: 1,
                dataset: 23,
                start: "m".into(),
                end: None,
            },
        }
    }

    #[test]
    fn topology_persists_across_reopen_and_enforces_bounds_and_conflicts() -> Result<()> {
        let dir = TempDir::new("lifecycle");
        let state = dir.0.join("nested").join("topology.img");
        let admin = "a".repeat(32);

        assert!(matches!(
            Topology::open(Path::new("relative/topology.img"), &admin),
            Err(Error::InvalidArgument(_))
        ));

        let topology = Topology::open(&state, &admin)?;
        let make = || sample_placement([0x22; 16], 1);
        assert!(matches!(
            topology.handle(Request::Authorize { placement: make() }),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            topology.handle(Request::Register {
                owner: make().owner,
                admin: "b".repeat(32),
            }),
            Err(Error::Unauthorized)
        ));
        topology.handle(Request::Register {
            owner: make().owner,
            admin: admin.clone(),
        })?;
        // Idempotent replay succeeds.
        topology.handle(Request::Register {
            owner: make().owner,
            admin: admin.clone(),
        })?;
        topology.handle(Request::Place {
            placement: make(),
            admin: admin.clone(),
        })?;
        topology.handle(Request::Authorize { placement: make() })?;
        drop(topology);

        let reopened = Topology::open(&state, &admin)?;
        reopened.handle(Request::Authorize { placement: make() })?;
        let mut conflicting = make();
        conflicting.owner.epoch = 2;
        assert!(matches!(
            reopened.handle(Request::Register {
                owner: conflicting.owner,
                admin: admin.clone(),
            }),
            Err(Error::Conflict(_))
        ));

        // Verify record limit bound directly on table length.
        let tx = reopened.db.begin_write()?;
        let mut table = tx.open_table(OWNERS)?;
        assert!(matches!(
            insert_bounded(&mut table, &[0x99; 16], b"v", 1),
            Err(Error::ResourceExhausted(_))
        ));
        drop(table);
        drop(tx);
        drop(reopened);

        // Corrupt existing file must fail closed.
        let corrupt = dir.0.join("corrupt.img");
        std::fs::write(&corrupt, b"not a volume store image")?;
        assert!(matches!(
            Topology::open(&corrupt, &admin),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
