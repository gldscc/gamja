mod agent;
pub(crate) mod auth;
mod blob;
mod block;
mod catalog;
mod config;
pub(crate) mod dispatch;
mod files;
pub(crate) mod limits;
mod listener;
mod metadata;
mod objects;
pub(crate) mod rbac;
mod registry;
pub(crate) mod routes;
mod services;
mod state;
mod table;
pub(crate) mod work;

pub use crate::rpc::frame::QosTier;
pub use config::{
    BlockAdminPeer, ControllerHandler, ControllerHttpRequest, ControllerHttpResponse,
    MemoryReserve, ServerConfig,
};
pub(crate) use config::{PeerConnection, ResponseBody, ServerState};
pub(crate) use dispatch::{reply_error, response};
pub use listener::{
    ServerHandle, start_blob, start_block, start_block_tls, start_controller_tls, start_metadata,
    start_multiplex, start_multiplex_tls, start_objects, start_objects_tls,
};
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use listener::{start_control, start_replication_server};
pub use rbac::{AuthMode, authorize_platform_table_peer};
pub use registry::{
    CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute,
    MAX_EXTENSION_PATH_LEN, MultiplexRouter, RpcServiceExtension,
};
pub use services::{
    BlockServices, CatalogServices, ControlPlaneServices, DataPlaneServices, FilesAdmissionHook,
    FilesDatasetResolver, FilesServices, MultiplexServices, MultiplexServicesBuilder,
    ObjectScopeResolver, ObjectServices, ReplicationPlaneServices, StateNamespaceResolver,
    StateServices,
};
pub use table::{TableServices, TableSplitPort};
