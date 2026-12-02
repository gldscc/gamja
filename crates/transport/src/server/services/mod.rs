//! Multiplexed RPC service registries organized into data, replication, and control planes.

mod multiplex;
mod planes;

pub use multiplex::{MultiplexServices, MultiplexServicesBuilder};
pub use planes::{
    BlockServices, CatalogServices, ControlPlaneServices, DataPlaneServices, FilesAdmissionHook,
    FilesDatasetResolver, FilesServices, ObjectScopeResolver, ObjectServices,
    ReplicationPlaneServices, StateNamespaceResolver, StateServices,
};
