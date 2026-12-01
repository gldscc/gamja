//! Hot-swapping pooled wrappers for Objects, State, Files, Catalog, and AgentAdmin.

mod files;
mod objects;
mod services;

pub use files::PooledFilesClient;
pub use objects::PooledObjectClient;
pub use services::{PooledAgentClient, PooledCatalogClient, PooledStateClient};
