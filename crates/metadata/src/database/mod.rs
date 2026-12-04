use crate::format::*;
use kv::Database;
use model::Error;
use model::Result;

pub struct MetadataStore {
    pub(crate) database: Database,
    pub(crate) allocator: Option<std::sync::Arc<dyn contracts::OperationAllocator>>,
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
        transaction.open_table(OPERATIONS)?;
        transaction.open_table(OBJECTS)?;
        transaction.open_table(crate::outbox::OUTBOX)?;
        transaction.open_table(crate::namespace::publication::PUBLICATIONS)?;
        transaction.commit()?;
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
            return Err(Error::corruption("unsupported metadata schema"));
        }
        {
            let transaction = store.database.begin_read()?;
            transaction.open_table(OPERATIONS)?;
            transaction.open_table(OBJECTS)?;
            crate::outbox::verify_schema(&transaction)?;
            crate::namespace::publication::verify_schema(&transaction)?;
        }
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
        allocator: std::sync::Arc<dyn contracts::OperationAllocator>,
    ) -> Self {
        self.allocator = Some(allocator);
        self
    }
}
