use crate::format::*;
use kv::Database;
use model::Error;
use model::Result;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

#[derive(Clone, Copy)]
pub(crate) struct OpBatch {
    pub next: u128,
    pub end: u128,
}

pub struct MetadataStore {
    pub(crate) database: Database,
    pub(crate) allocator: Option<Arc<dyn contracts::OperationAllocator>>,
    pub(crate) outbox_len: Arc<AtomicU64>,
    #[allow(clippy::disallowed_types)]
    // Deliberate fail-closed panic fence matching `kv::Database` lock invariants.
    pub(crate) op_batches: Arc<std::sync::Mutex<HashMap<u64, OpBatch>>>,
}

impl MetadataStore {
    pub fn initialize(database: Database) -> Result<Self> {
        let transaction = database.begin_write()?;
        {
            let mut system = transaction.open_table(SYSTEM)?;
            system.insert("schema_version", SCHEMA_VERSION)?;
            system.insert("decision_outbox_version", 1)?;
            system.insert("object_publication_version", 1)?;
        }
        transaction.open_table(OP_COUNTERS)?;
        transaction.open_table(OPERATIONS)?;
        transaction.open_table(OBJECTS)?;
        transaction.open_table(crate::outbox::OUTBOX)?;
        transaction.open_table(crate::namespace::publication::PUBLICATIONS)?;
        transaction.commit()?;
        Ok(Self {
            database,
            allocator: None,
            outbox_len: Arc::new(AtomicU64::new(0)),
            #[allow(clippy::disallowed_types)] // Fail-closed per-dataset batched OP_COUNTERS state.
            op_batches: Arc::new(std::sync::Mutex::new(HashMap::new())),
        })
    }

    pub fn open_database(database: Database) -> Result<Self> {
        let store = Self {
            database,
            allocator: None,
            outbox_len: Arc::new(AtomicU64::new(0)),
            #[allow(clippy::disallowed_types)] // Fail-closed per-dataset batched OP_COUNTERS state.
            op_batches: Arc::new(std::sync::Mutex::new(HashMap::new())),
        };
        if store.schema_version()? != SCHEMA_VERSION {
            return Err(Error::corruption("unsupported metadata schema"));
        }
        let outbox_rows = {
            let transaction = store.database.begin_read()?;
            transaction.open_table(OP_COUNTERS)?;
            transaction.open_table(OPERATIONS)?;
            transaction.open_table(OBJECTS)?;
            let outbox_rows = crate::outbox::verify_schema(&transaction)?;
            crate::namespace::publication::verify_schema(&transaction)?;
            outbox_rows
        };
        store.outbox_len.store(outbox_rows, Ordering::Release);
        Ok(store)
    }

    pub fn schema_version(&self) -> Result<u64> {
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(SYSTEM)?;
        let version = table
            .get("schema_version")?
            .ok_or_else(|| Error::corruption("missing metadata schema"))?;
        Ok(version.value())
    }

    pub fn with_operation_allocator(
        mut self,
        allocator: Arc<dyn contracts::OperationAllocator>,
    ) -> Self {
        self.allocator = Some(allocator);
        self
    }
}
