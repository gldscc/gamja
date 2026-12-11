use crate::api::{error_json, error_response};
use contracts::table::{TableSchema, is_platform_table_name};
use model::{Error, Result};
use pki::PeerRole;
use transport::{ControllerHttpResponse, authorize_platform_table_peer};

/// Authorize `role` for read or write access to `schema`.
///
/// User-owned tables pass through (governed by route-level role checks).
/// Platform-managed tables delegate to [`authorize_platform_table_peer`];
/// any `_gamja.*` table lacking `PlatformManaged` ownership metadata fails closed.
pub(crate) fn authorize_table_schema_peer(
    role: PeerRole,
    schema: &TableSchema,
    is_write: bool,
) -> Result<()> {
    if let Some(service) = schema.platform_service() {
        authorize_platform_table_peer(role, service, &schema.name, is_write)
    } else if schema.is_platform_managed() || is_platform_table_name(&schema.name) {
        Err(Error::Unauthorized)
    } else {
        Ok(())
    }
}

/// HTTP form of [`authorize_table_schema_peer`]: an authenticated peer without the grant gets `403`.
pub(super) fn require_table_schema_peer(
    role: PeerRole,
    schema: &TableSchema,
    is_write: bool,
) -> std::result::Result<(), ControllerHttpResponse> {
    authorize_table_schema_peer(role, schema, is_write).map_err(|err| match err {
        Error::Unauthorized => error_json(403, "SPIFFE peer role not permitted for table"),
        other => error_response(other),
    })
}

#[cfg(test)]
mod tests {
    use super::authorize_table_schema_peer;
    use contracts::table::{
        AttributeType, KeyAttribute, KeySchema, PlatformService, ProvisionedThroughput, TableId,
        TableOwnership, TableSchema,
    };
    use model::Error;
    use pki::PeerRole;

    fn schema_with(name: &str, ownership: TableOwnership) -> TableSchema {
        TableSchema {
            id: TableId(42),
            name: name.into(),
            ownership,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_700_000_000_000,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        }
    }

    #[test]
    fn authorize_table_schema_peer_enforces_platform_ownership_and_fails_closed() {
        let user = schema_with("tenant_orders", TableOwnership::User);
        assert!(authorize_table_schema_peer(PeerRole::GatewayTable, &user, true).is_ok());
        assert!(authorize_table_schema_peer(PeerRole::CliAdmin, &user, true).is_ok());

        let idp = schema_with(
            "_gamja.idp.users",
            TableOwnership::PlatformManaged {
                service: PlatformService::Idp,
            },
        );
        assert!(authorize_table_schema_peer(PeerRole::Controller, &idp, true).is_ok());
        assert!(authorize_table_schema_peer(PeerRole::Console, &idp, true).is_ok());
        assert!(authorize_table_schema_peer(PeerRole::IdVault, &idp, true).is_ok());
        assert!(matches!(
            authorize_table_schema_peer(PeerRole::GatewayTable, &idp, true),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            authorize_table_schema_peer(PeerRole::GatewayS3, &idp, true),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            authorize_table_schema_peer(PeerRole::CliAdmin, &idp, true),
            Err(Error::Unauthorized)
        ));

        // Corrupted/untagged `_gamja.*` table name fails closed even for privileged roles.
        let untagged_platform = schema_with("_gamja.idp.users", TableOwnership::User);
        assert!(matches!(
            authorize_table_schema_peer(PeerRole::Controller, &untagged_platform, true),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            authorize_table_schema_peer(PeerRole::GatewayTable, &untagged_platform, false),
            Err(Error::Unauthorized)
        ));
    }
}
