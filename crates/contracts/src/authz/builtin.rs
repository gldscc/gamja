//! Built-in IAM policies for internal SPIFFE mTLS cluster peer roles (`PEER_POLICIES`).
//!
//! Maintains 100% parity with `crates/transport/src/server/rbac.rs` and `routes.rs`
//! across `:7000` RPC routes, `:7443` consensus routes, `StateStore` namespaces,
//! object scopes, catalog mutations, and vector compaction.

use super::{
    compile::compile_policy,
    policy::{CompiledPolicy, PolicyKind},
};
use std::sync::{Arc, OnceLock};

/// Declarative built-in peer role policy entry.
#[derive(Clone, Copy, Debug)]
pub struct BuiltinPeerPolicySpec {
    pub role: &'static str,
    pub policy_json: &'static str,
}

const AGENT_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AgentRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/repl/quorum/*",
        "arn:gamja:rpc:::/v1/repl/shard/*",
        "arn:gamja:rpc:::/v1/control",
        "arn:gamja:rpc:::/v1/metadata",
        "arn:gamja:rpc:::/v1/blob/*",
        "arn:gamja:rpc:::/v1/table/split",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/table/admin",
        "arn:gamja:rpc:::/v1/agent/status",
        "arn:gamja:rpc:::/v1/agent/telemetry",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone"
      ]
    },
    {
      "Sid": "AgentTableCompact",
      "Effect": "Allow",
      "Action": "peer:CompactVectors",
      "Resource": "*"
    },
    {
      "Sid": "AgentObjectScope",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": "arn:gamja:object-scope:::user"
    }
  ]
}"#;

const CONTROLLER_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyLegacyDummyNamespaces",
      "Effect": "Deny",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::branches",
        "arn:gamja:state:::projections",
        "arn:gamja:state:::autorag"
      ]
    },
    {
      "Sid": "ControllerRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/repl/quorum/*",
        "arn:gamja:rpc:::/v1/repl/shard/*",
        "arn:gamja:rpc:::/v1/control",
        "arn:gamja:rpc:::/v1/metadata",
        "arn:gamja:rpc:::/v1/blob/*",
        "arn:gamja:rpc:::/v1/table/split",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/table/admin",
        "arn:gamja:rpc:::/v1/agent/status",
        "arn:gamja:rpc:::/v1/agent/telemetry",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "ControllerPrivilegedRpc",
      "Effect": "Allow",
      "Action": ["peer:AgentAdmin", "peer:BlockAdmin", "peer:Consensus"],
      "Resource": [
        "arn:gamja:rpc:::/v1/agent/admin",
        "arn:gamja:rpc:::/v1/block/admin",
        "arn:gamja:rpc:::/v1/ctrl/consensus/*"
      ]
    },
    {
      "Sid": "ControllerTableCompact",
      "Effect": "Allow",
      "Action": "peer:CompactVectors",
      "Resource": "*"
    },
    {
      "Sid": "ControllerCatalogMutation",
      "Effect": "Allow",
      "Action": ["peer:CatalogCreate", "peer:CatalogDelete"],
      "Resource": "arn:gamja:catalog:::*"
    },
    {
      "Sid": "ControllerStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource",
        "arn:gamja:state:::identity",
        "arn:gamja:state:::s3-state",
        "arn:gamja:state:::nfs-?*",
        "arn:gamja:state:::registry",
        "arn:gamja:state:::webdav-locks",
        "arn:gamja:state:::web-multipart",
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::__gamja_branch",
        "arn:gamja:state:::__gamja_table_branch",
        "arn:gamja:state:::__gamja_auto_rag",
        "arn:gamja:state:::__gamja_projection"
      ]
    }
  ]
}"#;

const CONSOLE_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ConsoleRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/agent/status",
        "arn:gamja:rpc:::/v1/agent/telemetry",
        "arn:gamja:rpc:::/v1/files",
        "arn:gamja:rpc:::/v1/files/read",
        "arn:gamja:rpc:::/v1/files/write",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/table/admin",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "ConsoleAgentAdminOptIn",
      "Effect": "Allow",
      "Action": "peer:AgentAdmin",
      "Resource": "arn:gamja:rpc:::/v1/agent/admin",
      "Condition": {
        "Bool": { "gamja:allow_console_admin": "true" }
      }
    },
    {
      "Sid": "ConsoleTableCompact",
      "Effect": "Allow",
      "Action": "peer:CompactVectors",
      "Resource": "*"
    },
    {
      "Sid": "ConsoleObjectScopes",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": [
        "arn:gamja:object-scope:::user",
        "arn:gamja:object-scope:::protocol:registry",
        "arn:gamja:object-scope:::tenant:web-multipart-parts"
      ]
    },
    {
      "Sid": "ConsoleCatalogMutation",
      "Effect": "Allow",
      "Action": ["peer:CatalogCreate", "peer:CatalogDelete"],
      "Resource": "arn:gamja:catalog:::*"
    },
    {
      "Sid": "ConsoleStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::identity",
        "arn:gamja:state:::web-multipart",
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource",
        "arn:gamja:state:::__gamja_branch",
        "arn:gamja:state:::__gamja_table_branch",
        "arn:gamja:state:::__gamja_auto_rag",
        "arn:gamja:state:::__gamja_projection"
      ]
    },
    {
      "Sid": "ConsoleStateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::registry",
        "arn:gamja:state:::__gamja_shield"
      ]
    }
  ]
}"#;

const GATEWAY_S3_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayS3RpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayS3ObjectScopes",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": [
        "arn:gamja:object-scope:::user",
        "arn:gamja:object-scope:::tenant:s3-parts"
      ]
    },
    {
      "Sid": "GatewayS3BucketCatalog",
      "Effect": "Allow",
      "Action": ["peer:CatalogCreate", "peer:CatalogDelete"],
      "Resource": "arn:gamja:catalog:::bucket"
    },
    {
      "Sid": "GatewayS3StateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::s3-state",
        "arn:gamja:state:::identity",
        "arn:gamja:state:::__gamja_auto_rag",
        "arn:gamja:state:::authz-resource"
      ]
    },
    {
      "Sid": "GatewayS3StateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::authz"
      ]
    }
  ]
}"#;

const GATEWAY_NFS_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayNfsRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/files",
        "arn:gamja:rpc:::/v1/files/read",
        "arn:gamja:rpc:::/v1/files/write",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayNfsStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": "arn:gamja:state:::nfs-?*"
    },
    {
      "Sid": "GatewayNfsStateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::__gamja_projection",
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource"
      ]
    }
  ]
}"#;

const GATEWAY_TABLE_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayTableRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayTableStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::identity",
        "arn:gamja:state:::__gamja_table_branch"
      ]
    },
    {
      "Sid": "GatewayTableStateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource"
      ]
    }
  ]
}"#;

const GATEWAY_REGISTRY_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayRegistryRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/objects",
        "arn:gamja:rpc:::/v1/objects/read",
        "arn:gamja:rpc:::/v1/objects/write",
        "arn:gamja:rpc:::/v1/objects/activation",
        "arn:gamja:rpc:::/v1/objects/clone",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayRegistryObjectScope",
      "Effect": "Allow",
      "Action": "peer:ObjectScope",
      "Resource": "arn:gamja:object-scope:::protocol:registry"
    },
    {
      "Sid": "GatewayRegistryStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::registry",
        "arn:gamja:state:::identity"
      ]
    },
    {
      "Sid": "GatewayRegistryStateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource"
      ]
    }
  ]
}"#;

const GATEWAY_WEBDAV_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "GatewayWebdavRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/files",
        "arn:gamja:rpc:::/v1/files/read",
        "arn:gamja:rpc:::/v1/files/write",
        "arn:gamja:rpc:::/v1/catalog",
        "arn:gamja:rpc:::/v1/table/op",
        "arn:gamja:rpc:::/v1/state"
      ]
    },
    {
      "Sid": "GatewayWebdavStateReadWrite",
      "Effect": "Allow",
      "Action": ["peer:StateRead", "peer:StateWrite"],
      "Resource": [
        "arn:gamja:state:::webdav-locks",
        "arn:gamja:state:::identity"
      ]
    },
    {
      "Sid": "GatewayWebdavStateReadOnly",
      "Effect": "Allow",
      "Action": "peer:StateRead",
      "Resource": [
        "arn:gamja:state:::__gamja_shield",
        "arn:gamja:state:::authz",
        "arn:gamja:state:::authz-resource"
      ]
    }
  ]
}"#;

const CSI_NODE_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CsiNodeRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/block",
        "arn:gamja:rpc:::/v1/block/read"
      ]
    }
  ]
}"#;

const CSI_CONTROLLER_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CsiControllerBlockAdmin",
      "Effect": "Allow",
      "Action": "peer:BlockAdmin",
      "Resource": "arn:gamja:rpc:::/v1/block/admin"
    }
  ]
}"#;

const CLI_ADMIN_POLICY_JSON: &str = r#"{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CliAdminRpcRoutes",
      "Effect": "Allow",
      "Action": "peer:RpcInvoke",
      "Resource": [
        "arn:gamja:rpc:::/v1/agent/status",
        "arn:gamja:rpc:::/v1/agent/telemetry",
        "arn:gamja:rpc:::/v1/table/admin"
      ]
    },
    {
      "Sid": "CliAdminPrivilegedRpc",
      "Effect": "Allow",
      "Action": ["peer:AgentAdmin", "peer:BlockAdmin"],
      "Resource": [
        "arn:gamja:rpc:::/v1/agent/admin",
        "arn:gamja:rpc:::/v1/block/admin"
      ]
    },
    {
      "Sid": "CliAdminTableCompact",
      "Effect": "Allow",
      "Action": "peer:CompactVectors",
      "Resource": "*"
    }
  ]
}"#;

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

/// Look up the compiled built-in policy for a [`crate::controller::PeerRole`].
#[cfg(feature = "control")]
pub fn peer_policy(role: crate::controller::PeerRole) -> Arc<CompiledPolicy> {
    peer_policy_for_role_name(role.as_str())
        .unwrap_or_else(|| panic!("missing builtin peer policy for {}", role.as_str()))
}
