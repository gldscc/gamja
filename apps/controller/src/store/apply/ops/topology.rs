use super::{append_outbox_event_in_tx, finish_audited_op};
use crate::audit::AuditInput;
use crate::store::{
    OPS_EXTERNAL_AUTH_KEY, OPS_FEATURE_GATE_KEY, OPS_STATE,
    apply::ApplyResult,
    commands::{RaftMeta, StoredExternalAuthConfig},
    decode_guard, encode,
    snapshot::{SecuritySnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use contracts::{
    events::{CloudEvent, EventSeverity},
    ops::ClusterFeatureGate,
};

pub(super) fn apply_update_feature_gate(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    gate: ClusterFeatureGate,
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let bytes = encode(&gate)?;
    tbl.insert(OPS_FEATURE_GATE_KEY, bytes.as_slice())?;
    drop(tbl);

    let mut delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            feature_gate: Some(gate.clone()),
            ..TopologySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    let evt = CloudEvent::new(
        format!(
            "upgrade-gate-{}-{}",
            gate.min_node_version, audit.timestamp_ms
        ),
        format!("gamja-controller/{}", audit.actor),
        "io.gamja.upgrade.feature_gate_activated",
        audit.timestamp_ms,
        gate.min_node_version.clone(),
        EventSeverity::Info,
        serde_json::json!({
            "min_node_version": gate.min_node_version,
            "active_features": gate.active_features,
        }),
    );
    let _ = append_outbox_event_in_tx(tx, meta, &mut delta, evt, audit.timestamp_ms)?;

    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_upsert_external_auth(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    config: StoredExternalAuthConfig,
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let bytes = encode(&config)?;
    tbl.insert(OPS_EXTERNAL_AUTH_KEY, bytes.as_slice())?;
    drop(tbl);

    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            external_auth: Some(config),
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}

pub(super) fn apply_rotate_scim_token(
    tx: &kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    token_hash: String,
    token_masked: String,
    updated_at_ms: u64,
    audit: AuditInput,
) -> ApplyResult {
    let mut tbl = tx.open_table(OPS_STATE)?;
    let mut config = decode_guard::<StoredExternalAuthConfig>(
        tbl.get(OPS_EXTERNAL_AUTH_KEY)?,
        "corrupt ops_state external_auth record",
    )?
    .unwrap_or_default();
    config.scim.token_hash = Some(token_hash);
    config.scim.token_masked = Some(token_masked);
    config.updated_at_ms = updated_at_ms;
    let bytes = encode(&config)?;
    tbl.insert(OPS_EXTERNAL_AUTH_KEY, bytes.as_slice())?;
    drop(tbl);

    let delta = SnapshotDelta {
        security: SecuritySnapshotDelta {
            external_auth: Some(config),
            ..SecuritySnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    finish_audited_op(tx, meta, audit, delta)
}
