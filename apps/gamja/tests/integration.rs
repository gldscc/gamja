// Compile the owner module independently while the main CLI is wired by the parent.
#[allow(dead_code)]
#[path = "../src/backend/nfs/mod.rs"]
pub(crate) mod nfs_backend;
mod backend {
    pub(crate) use crate::nfs_backend as nfs;
}
#[path = "../src/block_rpc.rs"]
mod block_rpc;
#[allow(dead_code, unused_imports)]
#[path = "../src/daemon/native/mod.rs"]
mod native;

#[path = "integration/asymmetric_replication.rs"]
mod asymmetric_replication;
#[path = "integration/native_cli.rs"]
mod native_cli;
#[path = "integration/native_daemon_config.rs"]
mod native_daemon_config;
#[path = "integration/native_env.rs"]
mod native_env;
#[path = "integration/native_shared_approval.rs"]
mod native_shared_approval;
