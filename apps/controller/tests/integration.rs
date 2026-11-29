#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/common.rs"]
mod common;

#[path = "integration/audit_chain.rs"]
mod audit_chain;
#[path = "integration/autorag.rs"]
mod autorag;
#[path = "integration/bootstrap.rs"]
mod bootstrap;
#[path = "integration/branches.rs"]
mod branches;
#[path = "integration/ca_enroll.rs"]
mod ca_enroll;
#[path = "integration/failover.rs"]
mod failover;
#[path = "integration/ops_admin_ops.rs"]
mod ops_admin_ops;
#[path = "integration/ops_events_hooks.rs"]
mod ops_events_hooks;
#[path = "integration/projections.rs"]
mod projections;
#[path = "integration/quorum_ha.rs"]
mod quorum_ha;
#[path = "integration/scale_10k.rs"]
mod scale_10k;
#[path = "integration/shield.rs"]
mod shield;
#[path = "integration/table_split.rs"]
mod table_split;
