use crate::{error::*, format::*};
use kv::Database;
use model::Result;

pub struct MetadataStore {
    pub(crate) database: Database,
    pub(crate) allocator: Option<std::sync::Arc<dyn contracts::OperationAllocator>>,
}

impl MetadataStore {
    pub fn initialize(database: Database) -> Result<Self> {
        let transaction = database.begin_write().map_err(backend)?;
        {
            let mut system = transaction.open_table(SYSTEM).map_err(backend)?;
            system
                .insert("schema_version", SCHEMA_VERSION)
                .map_err(backend)?;
            system
                .insert("decision_outbox_version", 1)
                .map_err(backend)?;
            system
                .insert("object_publication_version", 1)
                .map_err(backend)?;
        }
        transaction.open_table(OPERATIONS).map_err(backend)?;
        transaction.open_table(OBJECTS).map_err(backend)?;
        transaction
            .open_table(crate::outbox::OUTBOX)
            .map_err(backend)?;
        transaction
            .open_table(crate::namespace::publication::PUBLICATIONS)
            .map_err(backend)?;
        transaction.commit().map_err(unknown_commit)?;
        Ok(Self {
            database,
            allocator: None,
        })
    }

    pub fn open_database(database: Database) -> Result<Self> {
        let store = Self {
            database,
            allocator: None,
        };
        if store.schema_version()? != SCHEMA_VERSION {
            return Err(corrupt("unsupported metadata schema"));
        }
        {
            let transaction = store.database.begin_read().map_err(backend)?;
            transaction.open_table(OPERATIONS).map_err(backend)?;
            transaction.open_table(OBJECTS).map_err(backend)?;
            crate::outbox::verify_schema(&transaction)?;
            crate::namespace::publication::verify_schema(&transaction)?;
        }
        Ok(store)
    }

    pub fn schema_version(&self) -> Result<u64> {
        let transaction = self.database.begin_read().map_err(backend)?;
        let table = transaction.open_table(SYSTEM).map_err(backend)?;
        let version = table
            .get("schema_version")
            .map_err(backend)?
            .ok_or_else(|| corrupt("missing metadata schema"))?;
        Ok(version.value())
    }

    pub fn with_operation_allocator(
        mut self,
        allocator: std::sync::Arc<dyn contracts::OperationAllocator>,
    ) -> Self {
        self.allocator = Some(allocator);
        self
    }
}
