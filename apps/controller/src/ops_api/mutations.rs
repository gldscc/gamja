use crate::{
    api::{GuardedMutation, run_guarded_op},
    consensus::ConsensusEngine,
    store::{ControllerCommand, StoredHookConfig},
};
use contracts::{
    events::{HookUpsertRequest, OutboxEventRecord},
    ops::{IlmPolicy, SnapshotSchedule, TenantQuota},
};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use transport::{ControllerHttpResponse, control::HookIdRequest, pki::PeerPrincipal};

#[derive(Debug, Default, Deserialize)]
struct SseStreamRequest {
    #[serde(default)]
    since_seq: u64,
    #[serde(default)]
    wait_ms: u64,
}

pub(super) async fn handle_events_sse(
    consensus: &Arc<ConsensusEngine>,
    query: Option<&str>,
    body: &[u8],
) -> ControllerHttpResponse {
    let mut params = if body.is_empty() {
        SseStreamRequest::default()
    } else {
        serde_json::from_slice(body).unwrap_or_default()
    };
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "since_seq" {
                    if let Ok(seq) = v.parse::<u64>() {
                        params.since_seq = seq;
                    }
                } else if k == "wait_ms"
                    && let Ok(ms) = v.parse::<u64>()
                {
                    params.wait_ms = ms;
                }
            }
        }
    }
    let mut rx = consensus.store().subscribe_outbox();
    let mut records = consensus
        .store()
        .list_outbox_events(params.since_seq, 256)
        .unwrap_or_default();

    if records.is_empty() && params.wait_ms > 0 {
        let wait = Duration::from_millis(params.wait_ms.min(15_000));
        if let Ok(Ok(evt)) = tokio::time::timeout(wait, rx.recv()).await
            && evt.seq > params.since_seq
        {
            records.push(evt);
        }
    }

    ControllerHttpResponse {
        status: 200,
        content_type: "text/event-stream",
        body: format_sse_stream(&records, true),
        leader_hint: None,
    }
}

/// Format [`OutboxEventRecord`]s as an RFC/WHATWG Server-Sent Events (`text/event-stream`) payload.
pub fn format_sse_stream(records: &[OutboxEventRecord], include_keepalive: bool) -> Vec<u8> {
    let mut out = String::new();
    for rec in records {
        if let Ok(json) = rec.event.to_json() {
            out.push_str(&format!(
                "id: {}\nevent: {}\ndata: {}\n\n",
                rec.seq, rec.event.event_type, json
            ));
        }
    }
    if include_keepalive {
        out.push_str(": keepalive\n\n");
    }
    out.into_bytes()
}

pub(super) fn handle_upsert_hook(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: HookUpsertRequest,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        &peer,
        req,
        |r| r.validate(),
        |ctx, r| {
            let stored = StoredHookConfig::from_upsert(&r);
            let masked = stored.to_masked_config();
            let audit = ctx.audit(
                "hook_upsert",
                stored.id.clone(),
                format!("preset={} enabled={}", stored.preset, stored.enabled),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpsertHook {
                    hook: stored,
                    audit,
                },
                masked,
            ))
        },
        |ctx, _| {
            let _ = ctx.consensus.hooks().sync_from_store(ctx.consensus.store());
        },
    )
}

pub(super) fn handle_delete_hook(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: HookIdRequest,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        &peer,
        req,
        |r| r.validate(),
        |ctx, r| {
            let audit = ctx.audit(
                "hook_delete",
                r.hook_id.clone(),
                "deleted webhook configuration",
            );
            let hook_id = r.hook_id;
            Ok(GuardedMutation::new(
                ControllerCommand::DeleteHook {
                    hook_id: hook_id.clone(),
                    audit,
                },
                serde_json::json!({ "deleted": true, "hook_id": hook_id }),
            ))
        },
        |ctx, _| {
            let _ = ctx.consensus.hooks().sync_from_store(ctx.consensus.store());
        },
    )
}

pub(super) fn handle_upsert_quota(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    quota: TenantQuota,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        &peer,
        quota,
        |q| q.validate(),
        |ctx, q| {
            let audit = ctx.audit(
                "quota_upsert",
                q.tenant_id.clone(),
                format!("soft={} hard={}", q.soft_bytes, q.hard_bytes),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpsertTenantQuota {
                    quota: q.clone(),
                    audit,
                },
                q,
            ))
        },
        |_, _| {},
    )
}

pub(super) fn handle_upsert_ilm(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    policy: IlmPolicy,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        &peer,
        policy,
        |p| p.validate(),
        |ctx, mut p| {
            if p.updated_at_ms == 0 {
                p.updated_at_ms = ctx.now_ms;
            }
            let audit = ctx.audit(
                "ilm_policy_upsert",
                p.policy_id.clone(),
                format!("dataset={} rules={}", p.dataset, p.rules.len()),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpsertIlmPolicy {
                    policy: p.clone(),
                    audit,
                },
                p,
            ))
        },
        |_, _| {},
    )
}

pub(super) fn handle_upsert_schedule(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    schedule: SnapshotSchedule,
) -> ControllerHttpResponse {
    run_guarded_op(
        consensus,
        &peer,
        schedule,
        |s| s.validate(),
        |ctx, s| {
            let audit = ctx.audit(
                "backup_schedule_upsert",
                s.schedule_id.clone(),
                format!("dataset={} interval_secs={}", s.dataset, s.interval_secs),
            );
            Ok(GuardedMutation::new(
                ControllerCommand::UpsertSnapshotSchedule {
                    schedule: s.clone(),
                    audit,
                },
                s,
            ))
        },
        |_, _| {},
    )
}
