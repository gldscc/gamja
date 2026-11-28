//! Ultra-detailed, scrubbed, BLAKE3-hashed Tier-2 evidence dossier for Decision AI review.

mod collector;
mod digest;
mod summarizer;

use super::features::ClusterFeatureVector;
use crate::{
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::Tier2Action,
    scrubber::scrub_json_value,
};
use collector::{MAX_DOSSIER_TEXT_BYTES, collect_evidence, scrub_text_bounded};
use serde::{Deserialize, Serialize};
use summarizer::{
    build_cluster_summary, build_maintenance_status, build_recent_events, build_target_metrics,
};

/// Cluster-wide control-plane summary embedded in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierClusterSummary {
    pub cluster_id: String,
    pub term: u64,
    pub revision: u64,
    pub quorum_size: u64,
    pub total_nodes: u32,
    pub healthy_nodes: u32,
    pub degraded_nodes: u32,
    pub agents_summary: String,
    pub groups_summary: String,
}

/// Target node/group telemetry metrics embedded in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierTargetMetrics {
    pub target_id: String,
    pub disk_pressure_pct: u32,
    pub mem_pressure_pct: u32,
    pub repl_lag: u64,
    pub scrub_pct: u32,
    pub p99_ms: u64,
    pub features: ClusterFeatureVector,
}

/// Scrubbed recent cluster timeline event in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierTimelineEvent {
    pub time_ms: u64,
    pub severity: String,
    pub event_type: String,
    pub subject: String,
    pub summary: String,
}

/// Maintenance window conflict assessment in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DossierMaintenanceStatus {
    #[serde(default)]
    pub in_flight: Vec<String>,
    pub conflict_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_detail: Option<String>,
}

/// Ultra-detailed, scrubbed, BLAKE3-hashed Tier-2 evidence dossier for Decision AI review
/// and operator inspection. Zero secrets, tokens, or raw data payloads are ever included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier2EvidenceDossier {
    pub cluster_summary: DossierClusterSummary,
    pub target_metrics: DossierTargetMetrics,
    #[serde(default)]
    pub recent_events: Vec<DossierTimelineEvent>,
    pub maintenance: DossierMaintenanceStatus,
    pub blast_radius: String,
    #[serde(default)]
    pub preflight_results: Vec<String>,
    pub rollback_plan: String,
    pub evidence_hash: String,
}

/// Inputs bundled to assemble a [`Tier2EvidenceDossier`].
pub struct DossierAssembleInput<'a> {
    pub alert: &'a AlertEvent,
    pub action: &'a Tier2Action,
    pub blast_radius: &'a str,
    pub rollback_plan: &'a str,
    pub features: &'a ClusterFeatureVector,
    pub evidence: Option<&'a EvidenceBundle>,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub backend: &'a dyn ClusterBackend,
}

impl Tier2EvidenceDossier {
    /// Assemble a scrubbed Tier-2 evidence dossier from `ClusterBackend` metadata,
    /// preflight `EvidenceBundle`, `ClusterFeatureVector`, and `MaintenanceConflictGuard`,
    /// then seal it with a canonical BLAKE3 `evidence_hash`.
    pub async fn assemble(input: DossierAssembleInput<'_>) -> Self {
        let collected =
            collect_evidence(input.alert, input.action, input.evidence, input.backend).await;
        let (scrubbed_details, _) = scrub_json_value(&input.alert.details);

        let cluster_summary = build_cluster_summary(
            input.alert,
            input.features,
            collected.health_json.as_ref(),
            collected.metrics_json.as_ref(),
            &scrubbed_details,
        );
        let target_metrics = build_target_metrics(
            &collected.target_id,
            input.features,
            collected.metrics_json.as_ref(),
            collected.scrub_json.as_ref(),
            &scrubbed_details,
        );
        let recent_events = build_recent_events(input.alert, collected.logs_json.as_ref());
        let maintenance = build_maintenance_status(
            input.alert,
            input.maintenance,
            collected.health_json.as_ref(),
        );

        let mut dossier = Self {
            cluster_summary,
            target_metrics,
            recent_events,
            maintenance,
            blast_radius: scrub_text_bounded(input.blast_radius, MAX_DOSSIER_TEXT_BYTES),
            preflight_results: collected.preflight_results,
            rollback_plan: scrub_text_bounded(input.rollback_plan, MAX_DOSSIER_TEXT_BYTES),
            evidence_hash: String::new(),
        };
        digest::seal_assembled(&mut dossier);
        dossier
    }

    /// Scrub all fields in a single deterministic pass and compute the canonical BLAKE3
    /// hex digest of the scrubbed dossier JSON (with `evidence_hash` excluded).
    pub fn scrub_and_seal(&mut self) {
        digest::scrub_and_seal(self);
    }

    /// Compute the canonical BLAKE3 hex digest over the dossier JSON with `evidence_hash` empty.
    pub fn compute_evidence_hash(&self) -> String {
        digest::compute_evidence_hash(self)
    }

    /// Verify that `self.evidence_hash` matches the canonical BLAKE3 digest of this dossier.
    pub fn verify_evidence_hash(&self) -> bool {
        digest::verify_evidence_hash(self)
    }

    /// Return a scrubbed `serde_json::Value` representation safe for outbound Decision AI prompts.
    pub fn to_scrubbed_json(&self) -> serde_json::Value {
        digest::to_scrubbed_json(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        playbooks::{BoxFuture, EvidenceItem, PlaybookKind},
        policy::Tier0Tool,
    };
    use contracts::events::EventSeverity;
    use serde_json::json;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::sync::Barrier;

    struct DummyBackend;

    impl ClusterBackend for DummyBackend {
        fn execute_tier0<'a>(
            &'a self,
            tool: &'a Tier0Tool,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async move {
                match tool {
                    Tier0Tool::GetClusterHealth => Ok(json!({
                        "cluster_id": "prod-kr",
                        "term": 7,
                        "revision": 42,
                        "quorum_size": 3,
                        "agents_count": 3,
                        "replica_groups_count": 2,
                        "sub_quorum_groups": 1,
                        "secret_leak": "Bearer topsecret-health-token"
                    })),
                    Tier0Tool::GetNodeMetrics { .. } => Ok(json!({
                        "nodes": [{
                            "node_id": "node-03",
                            "state": "degraded",
                            "lag_orders": 19,
                            "api_key": "sk-or-v1-leaked9999999999"
                        }]
                    })),
                    Tier0Tool::GetScrubStatus { .. } => Ok(json!({
                        "scrub": [{ "node_id": "node-03", "scrub_lag_pct": 12 }]
                    })),
                    Tier0Tool::ListLogMetadata { .. } => Ok(json!({
                        "events": [{
                            "time_ms": 1_700_000_000_100u64,
                            "severity": "critical",
                            "type": "io.gamja.quorum.degraded",
                            "subject": "rg-99",
                            "summary": "email=ops@example.com token=supersecret123"
                        }]
                    })),
                    Tier0Tool::ExplainPlacement { .. } => Ok(json!({})),
                }
            })
        }

        fn execute_tier1<'a>(
            &'a self,
            _action: &'a crate::policy::Tier1Action,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }

        fn execute_tier2_approved<'a>(
            &'a self,
            _action: &'a Tier2Action,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }
    }

    struct ConcurrentProbeBackend {
        barrier: Arc<Barrier>,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        reverse_delays: bool,
    }

    impl ClusterBackend for ConcurrentProbeBackend {
        fn execute_tier0<'a>(
            &'a self,
            tool: &'a Tier0Tool,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async move {
                let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_in_flight.fetch_max(current, Ordering::SeqCst);

                tokio::time::timeout(Duration::from_secs(2), self.barrier.wait())
                    .await
                    .expect("all 4 Tier0 RPCs must run concurrently via tokio::join!");

                if self.reverse_delays {
                    let delay_ms = match tool {
                        Tier0Tool::GetClusterHealth => 30,
                        Tier0Tool::GetNodeMetrics { .. } => 20,
                        Tier0Tool::GetScrubStatus { .. } => 10,
                        Tier0Tool::ListLogMetadata { .. } => 0,
                        Tier0Tool::ExplainPlacement { .. } => 0,
                    };
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }

                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                DummyBackend.execute_tier0(tool).await
            })
        }

        fn execute_tier1<'a>(
            &'a self,
            _action: &'a crate::policy::Tier1Action,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }

        fn execute_tier2_approved<'a>(
            &'a self,
            _action: &'a Tier2Action,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }
    }

    fn sample_inputs() -> (
        AlertEvent,
        Tier2Action,
        ClusterFeatureVector,
        EvidenceBundle,
        MaintenanceConflictGuard,
    ) {
        let alert = AlertEvent {
            event_id: "evt-1".to_owned(),
            cluster: "prod-kr".to_owned(),
            zone: "az-a".to_owned(),
            subject: "rg-99".to_owned(),
            event_type: "io.gamja.quorum.degraded".to_owned(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1_700_000_000_000,
            summary: "sub-quorum Authorization: Bearer alert-secret-token-xyz".to_owned(),
            details: json!({ "sub_quorum_groups": 1, "group_id": "rg-99" }),
        };
        let action = Tier2Action::ForceFailover {
            group_id: "rg-99".to_owned(),
            target_replica_id: "rep-2".to_owned(),
            reason: "sub-quorum".to_owned(),
        };
        let features = ClusterFeatureVector {
            sub_quorum_groups: 1,
            degraded_nodes: 1,
            p99_latency_ms: 210,
            max_disk_pressure_pct: 74,
            max_mem_pressure_pct: 52,
            subject: "rg-99".to_owned(),
            severity: EventSeverity::Critical,
            kind: "io.gamja.quorum.degraded".to_owned(),
            ..Default::default()
        };
        let evidence = EvidenceBundle {
            playbook: PlaybookKind::QuorumDegraded,
            collected_at_ms: 1_700_000_000_000,
            items: vec![EvidenceItem {
                tool: "explain_placement".to_owned(),
                summary: "dsn=https://admin:hunter2@db.internal/gamja".to_owned(),
            }],
            truncated: false,
            zero_data_payload_reads: true,
        };
        let guard = MaintenanceConflictGuard::new();
        (alert, action, features, evidence, guard)
    }

    #[tokio::test]
    async fn dossier_scrubs_all_secrets_and_verifies_blake3_hash() {
        let (alert, action, features, evidence, guard) = sample_inputs();
        let backend = DummyBackend;

        let dossier = Tier2EvidenceDossier::assemble(DossierAssembleInput {
            alert: &alert,
            action: &action,
            blast_radius: &action.blast_radius(),
            rollback_plan: &action.rollback_hint(),
            features: &features,
            evidence: Some(&evidence),
            maintenance: &guard,
            backend: &backend,
        })
        .await;

        assert!(dossier.verify_evidence_hash());
        assert_eq!(dossier.evidence_hash.len(), 64);
        assert_eq!(dossier.cluster_summary.term, 7);
        assert_eq!(dossier.cluster_summary.revision, 42);
        assert_eq!(dossier.cluster_summary.quorum_size, 3);
        assert_eq!(dossier.target_metrics.repl_lag, 19);
        assert_eq!(dossier.target_metrics.scrub_pct, 12);

        let serialized = serde_json::to_string(&dossier).unwrap();
        for secret in [
            "alert-secret-token-xyz",
            "topsecret-health-token",
            "sk-or-v1-leaked9999999999",
            "ops@example.com",
            "supersecret123",
            "admin:hunter2",
        ] {
            assert!(!serialized.contains(secret), "secret leaked: {secret}");
        }
    }

    #[tokio::test]
    async fn assemble_runs_tier0_rpcs_in_parallel_with_deterministic_order_and_digest() {
        let (alert, action, features, evidence, guard) = sample_inputs();
        let serial_equiv = Tier2EvidenceDossier::assemble(DossierAssembleInput {
            alert: &alert,
            action: &action,
            blast_radius: &action.blast_radius(),
            rollback_plan: &action.rollback_hint(),
            features: &features,
            evidence: Some(&evidence),
            maintenance: &guard,
            backend: &DummyBackend,
        })
        .await;

        let probe_a = ConcurrentProbeBackend {
            barrier: Arc::new(Barrier::new(4)),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            reverse_delays: false,
        };
        let dossier_a = Tier2EvidenceDossier::assemble(DossierAssembleInput {
            alert: &alert,
            action: &action,
            blast_radius: &action.blast_radius(),
            rollback_plan: &action.rollback_hint(),
            features: &features,
            evidence: Some(&evidence),
            maintenance: &guard,
            backend: &probe_a,
        })
        .await;
        assert_eq!(probe_a.max_in_flight.load(Ordering::SeqCst), 4);

        let probe_b = ConcurrentProbeBackend {
            barrier: Arc::new(Barrier::new(4)),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            reverse_delays: true,
        };
        let dossier_b = Tier2EvidenceDossier::assemble(DossierAssembleInput {
            alert: &alert,
            action: &action,
            blast_radius: &action.blast_radius(),
            rollback_plan: &action.rollback_hint(),
            features: &features,
            evidence: Some(&evidence),
            maintenance: &guard,
            backend: &probe_b,
        })
        .await;
        assert_eq!(probe_b.max_in_flight.load(Ordering::SeqCst), 4);

        assert_eq!(dossier_a, serial_equiv);
        assert_eq!(dossier_b, serial_equiv);
        assert_eq!(dossier_a.evidence_hash, dossier_b.evidence_hash);
        assert_eq!(dossier_a.preflight_results.len(), 5);
        assert!(dossier_a.preflight_results[0].starts_with("explain_placement:"));
        assert!(dossier_a.preflight_results[1].starts_with("get_cluster_health:"));
        assert!(dossier_a.preflight_results[2].starts_with("get_node_metrics:"));
        assert!(dossier_a.preflight_results[3].starts_with("get_scrub_status:"));
        assert!(dossier_a.preflight_results[4].starts_with("list_log_metadata:"));
    }

    #[tokio::test]
    async fn scrub_and_seal_is_idempotent_and_preserves_evidence_hash() {
        let (alert, action, features, evidence, guard) = sample_inputs();
        let mut dossier = Tier2EvidenceDossier::assemble(DossierAssembleInput {
            alert: &alert,
            action: &action,
            blast_radius: &action.blast_radius(),
            rollback_plan: &action.rollback_hint(),
            features: &features,
            evidence: Some(&evidence),
            maintenance: &guard,
            backend: &DummyBackend,
        })
        .await;

        let initial_hash = dossier.evidence_hash.clone();
        let snapshot = dossier.clone();
        dossier.scrub_and_seal();
        assert!(dossier.verify_evidence_hash());
        assert_eq!(dossier.evidence_hash, initial_hash);
        assert_eq!(dossier, snapshot);

        let mut manual = dossier.clone();
        manual.blast_radius = "token=manual-leak".to_owned();
        manual.evidence_hash = "stale".to_owned();
        manual.scrub_and_seal();
        assert!(manual.verify_evidence_hash());
        assert!(!manual.blast_radius.contains("manual-leak"));
        let sealed_hash = manual.evidence_hash.clone();
        manual.scrub_and_seal();
        assert_eq!(manual.evidence_hash, sealed_hash);
    }
}
