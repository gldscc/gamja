//! Single-pass field scrubbing and canonical BLAKE3 digest sealing for [`super::Tier2EvidenceDossier`].

use super::Tier2EvidenceDossier;
use crate::scrubber::{scrub_json_value, scrub_outbound};

pub(super) fn seal_assembled(dossier: &mut Tier2EvidenceDossier) {
    // Collection & summarization already scrubbed `preflight_results`, `recent_events[*].summary`,
    // `blast_radius`, and `rollback_plan`; scrub only the remaining summary fields here.
    scrub_summary_fields_in_place(dossier);
    dossier.evidence_hash = compute_evidence_hash(dossier);
}

pub(super) fn scrub_and_seal(dossier: &mut Tier2EvidenceDossier) {
    scrub_summary_fields_in_place(dossier);
    for ev in &mut dossier.recent_events {
        scrub_str_in_place(&mut ev.summary);
    }
    scrub_str_in_place(&mut dossier.blast_radius);
    for item in &mut dossier.preflight_results {
        scrub_str_in_place(item);
    }
    scrub_str_in_place(&mut dossier.rollback_plan);
    dossier.evidence_hash = compute_evidence_hash(dossier);
}

pub(super) fn compute_evidence_hash(dossier: &Tier2EvidenceDossier) -> String {
    let mut canonical = dossier.clone();
    canonical.evidence_hash.clear();
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    model::hex::encode(blake3::hash(&bytes).as_bytes())
}

pub(super) fn verify_evidence_hash(dossier: &Tier2EvidenceDossier) -> bool {
    !dossier.evidence_hash.is_empty() && dossier.evidence_hash == compute_evidence_hash(dossier)
}

pub(super) fn to_scrubbed_json(dossier: &Tier2EvidenceDossier) -> serde_json::Value {
    let val = serde_json::to_value(dossier).unwrap_or(serde_json::Value::Null);
    scrub_json_value(&val).0
}

fn scrub_summary_fields_in_place(dossier: &mut Tier2EvidenceDossier) {
    scrub_str_in_place(&mut dossier.cluster_summary.cluster_id);
    scrub_str_in_place(&mut dossier.cluster_summary.agents_summary);
    scrub_str_in_place(&mut dossier.cluster_summary.groups_summary);

    scrub_str_in_place(&mut dossier.target_metrics.target_id);
    scrub_str_in_place(&mut dossier.target_metrics.features.subject);
    scrub_str_in_place(&mut dossier.target_metrics.features.kind);
    scrub_opt_in_place(&mut dossier.target_metrics.features.group_id);
    scrub_opt_in_place(&mut dossier.target_metrics.features.standby_replica_id);
    scrub_opt_in_place(&mut dossier.target_metrics.features.principal_id);
    scrub_opt_in_place(&mut dossier.target_metrics.features.bucket);

    for ev in &mut dossier.recent_events {
        scrub_str_in_place(&mut ev.severity);
        scrub_str_in_place(&mut ev.event_type);
        scrub_str_in_place(&mut ev.subject);
    }
    for item in &mut dossier.maintenance.in_flight {
        scrub_str_in_place(item);
    }
    scrub_opt_in_place(&mut dossier.maintenance.conflict_detail);
}

fn scrub_str_in_place(field: &mut String) {
    *field = scrub_outbound(field).sanitized;
}

fn scrub_opt_in_place(field: &mut Option<String>) {
    *field = field.as_deref().map(|s| scrub_outbound(s).sanitized);
}
