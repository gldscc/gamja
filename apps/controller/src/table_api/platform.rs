use super::crud::create_and_sync_table;
use crate::{
    api::{error_response, ok_json, propose_error_response},
    consensus::ConsensusEngine,
};
use contracts::table::{
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, EnsuredPlatformTable,
};
use model::{Error, io::Class};
use parking_lot::Mutex;
use pki::{PeerPrincipal, now_ms};
use transport::{ControllerHttpResponse, authorize_platform_table_peer};

static PLATFORM_ENSURE_LOCK: Mutex<()> = Mutex::new(());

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
