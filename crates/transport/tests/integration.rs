#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/block_import.rs"]
mod block_import;
#[path = "integration/common.rs"]
mod common;
#[path = "integration/multi_group_routing.rs"]
mod multi_group_routing;
#[path = "integration/multiplex_agent.rs"]
mod multiplex_agent;
#[path = "integration/owner_paths.rs"]
mod owner_paths;
#[path = "integration/table_rpc.rs"]
mod table_rpc;
