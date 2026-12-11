//! Built-in IAM policies for internal SPIFFE mTLS cluster peer roles (`PEER_POLICIES`).
//!
//! Maintains 100% parity with `crates/transport/src/server/rbac.rs` and `routes.rs`
//! across `:7000` RPC routes, `:7443` consensus routes, extension RPCs,
//! platform-managed `_gamja.*` tables, object scopes, catalog mutations, and vector compaction.

mod core_roles;
mod gateway_roles;

use super::{
    compile::compile_policy,
    policy::{CompiledPolicy, PolicyKind},
};
use core_roles::{
    AGENT_POLICY_JSON, AUTOPILOT_POLICY_JSON, CLI_ADMIN_POLICY_JSON, CONSOLE_POLICY_JSON,
    CONTROLLER_POLICY_JSON, CSI_CONTROLLER_POLICY_JSON, CSI_NODE_POLICY_JSON, ID_VAULT_POLICY_JSON,
};
use gateway_roles::{
    GATEWAY_FUNCTION_POLICY_JSON, GATEWAY_KVSTORE_POLICY_JSON, GATEWAY_NFS_POLICY_JSON,
    GATEWAY_RDB_POLICY_JSON, GATEWAY_REGISTRY_POLICY_JSON, GATEWAY_S3_POLICY_JSON,
    GATEWAY_SQS_POLICY_JSON, GATEWAY_TABLE_POLICY_JSON, GATEWAY_WEBDAV_POLICY_JSON,
};
use std::sync::{Arc, OnceLock};

/// Declarative built-in peer role policy entry.
#[derive(Clone, Copy, Debug)]
pub struct BuiltinPeerPolicySpec {
    pub role: &'static str,
    pub policy_json: &'static str,
}

/// Single Source of Truth table of built-in SPIFFE peer mTLS IAM policies.
pub const PEER_POLICIES: &[BuiltinPeerPolicySpec] = &[
    BuiltinPeerPolicySpec {
        role: "agent",
        policy_json: AGENT_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "controller",
        policy_json: CONTROLLER_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "console",
        policy_json: CONSOLE_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "gateway-s3",
        policy_json: GATEWAY_S3_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "gateway-nfs",
        policy_json: GATEWAY_NFS_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "gateway-table",
        policy_json: GATEWAY_TABLE_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "gateway-registry",
        policy_json: GATEWAY_REGISTRY_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "gateway-webdav",
        policy_json: GATEWAY_WEBDAV_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "gateway-sqs",
        policy_json: GATEWAY_SQS_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "gateway-rdb",
        policy_json: GATEWAY_RDB_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "gateway-function",
        policy_json: GATEWAY_FUNCTION_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "gateway-kvstore",
        policy_json: GATEWAY_KVSTORE_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "id-vault",
        policy_json: ID_VAULT_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "autopilot",
        policy_json: AUTOPILOT_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "csi-node",
        policy_json: CSI_NODE_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "csi-controller",
        policy_json: CSI_CONTROLLER_POLICY_JSON,
    },
    BuiltinPeerPolicySpec {
        role: "cli-admin",
        policy_json: CLI_ADMIN_POLICY_JSON,
    },
];

static COMPILED_PEER_POLICIES: OnceLock<Vec<(&'static str, Arc<CompiledPolicy>)>> = OnceLock::new();

fn compiled_table() -> &'static [(&'static str, Arc<CompiledPolicy>)] {
    COMPILED_PEER_POLICIES.get_or_init(|| {
        PEER_POLICIES
            .iter()
            .map(|spec| {
                let compiled = compile_policy(spec.policy_json, PolicyKind::Managed)
                    .unwrap_or_else(|e| panic!("invalid builtin peer policy {}: {e}", spec.role));
                (spec.role, Arc::new(compiled))
            })
            .collect()
    })
}

/// Look up the compiled built-in policy for a SPIFFE role string (`PeerRole::as_str()`).
pub fn peer_policy_for_role_name(role: &str) -> Option<Arc<CompiledPolicy>> {
    compiled_table()
        .iter()
        .find(|(r, _)| *r == role)
        .map(|(_, pol)| Arc::clone(pol))
}
