use super::crud::create_and_sync_table;
use crate::{
    api::{error_response, ok_json, propose_error_response},
    consensus::ConsensusEngine,
};
use contracts::table::{
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable, TableSchema,
    is_platform_table_name,
};
use model::{Error, Result, io::Class};
use parking_lot::Mutex;
use pki::{PeerPrincipal, PeerRole, now_ms};
use transport::{ControllerHttpResponse, authorize_platform_table_peer};

static PLATFORM_ENSURE_LOCK: Mutex<()> = Mutex::new(());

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

pub(super) fn handle_ensure_platform_tables(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: EnsurePlatformTablesRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    for spec in &req.tables {
        if let Err(err) = authorize_platform_table_peer(peer.role, spec.service, &spec.name, true) {
            return error_response(err);
        }
    }

    let _guard = PLATFORM_ENSURE_LOCK.lock();
    let store = consensus.store();
    let mut ensured = Vec::with_capacity(req.tables.len());

    for spec in &req.tables {
        match store.get_table_by_name(&spec.name) {
            Ok(Some(existing)) => {
                if !spec.matches_existing(&existing) {
                    return error_response(Error::Conflict(
                        format!(
                            "platform table '{}' exists with conflicting schema",
                            spec.name
                        )
                        .into(),
                    ));
                }
                match store.get_partition_directory(existing.id) {
                    Ok(Some(_)) => {}
                    Ok(None) => return error_response(Error::NotFound),
                    Err(err) => return error_response(err),
                }
                ensured.push(EnsuredPlatformTable {
                    table_id: existing.id,
                    name: existing.name,
                    service: spec.service,
                    created: false,
                });
            }
            Ok(None) => {
                let table_id = store.allocate_table_id();
                let schema = match spec.to_table_schema(table_id, now_ms()) {
                    Ok(s) => s,
                    Err(err) => return error_response(err),
                };
                match model::io::with_class(Class::Control, || {
                    create_and_sync_table(consensus, &peer, schema, 1)
                }) {
                    Ok((created_schema, _dir)) => {
                        ensured.push(EnsuredPlatformTable {
                            table_id: created_schema.id,
                            name: created_schema.name,
                            service: spec.service,
                            created: true,
                        });
                    }
                    Err(resp) => return resp,
                }
            }
            Err(err) => return error_response(err),
        }
    }

    ok_json(&EnsurePlatformTablesReply { tables: ensured })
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
