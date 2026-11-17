use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitMetricPhase {
    WriterAdmission,
    GroupMutexWait,
    OverlayApply,
    PendingWrite,
    PayloadFlush,
    RootPublish,
    WitnessA,
    WitnessB,
    DeviceCommit,
    #[default]
    TransactionCommit,
}
impl CommitMetricPhase {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "writer_admission" => Self::WriterAdmission,
            "group_mutex_wait" => Self::GroupMutexWait,
            "overlay_apply" => Self::OverlayApply,
            "pending_write" => Self::PendingWrite,
            "payload_flush" => Self::PayloadFlush,
            "root_publish" => Self::RootPublish,
            "witness_a" => Self::WitnessA,
            "witness_b" => Self::WitnessB,
            "device_commit" => Self::DeviceCommit,
            "transaction_commit" => Self::TransactionCommit,
            _ => return None,
        })
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PhaseSummary {
    pub phase: CommitMetricPhase,
    pub count: u64,
    pub errors: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitMetricsStatus {
    pub phases: Vec<PhaseSummary>,
    pub histogram_phase: CommitMetricPhase,
    pub histogram: Vec<u64>,
    pub write_calls: u64,
    pub write_requested_bytes: u64,
    pub write_completed_bytes: u64,
    pub write_errors: u64,
    pub flush_calls: u64,
    pub flush_errors: u64,
    pub data_flush_calls: u64,
    pub all_flush_calls: u64,
}
impl CommitMetricsStatus {
    pub fn snapshot(c: volume::telemetry::CommitCounters, phase: CommitMetricPhase) -> Self {
        let selected = match phase {
            CommitMetricPhase::WriterAdmission => &c.writer_admission,
            CommitMetricPhase::GroupMutexWait => &c.group_mutex_wait,
            CommitMetricPhase::OverlayApply => &c.overlay_apply,
            CommitMetricPhase::PendingWrite => &c.pending_write,
            CommitMetricPhase::PayloadFlush => &c.payload_flush,
            CommitMetricPhase::RootPublish => &c.root_publish,
            CommitMetricPhase::WitnessA => &c.witness_a,
            CommitMetricPhase::WitnessB => &c.witness_b,
            CommitMetricPhase::DeviceCommit => &c.device_commit,
            CommitMetricPhase::TransactionCommit => &c.transaction_commit,
        };
        let histogram = selected.histogram.to_vec();
        let phases = [
            (CommitMetricPhase::WriterAdmission, &c.writer_admission),
            (CommitMetricPhase::GroupMutexWait, &c.group_mutex_wait),
            (CommitMetricPhase::OverlayApply, &c.overlay_apply),
            (CommitMetricPhase::PendingWrite, &c.pending_write),
            (CommitMetricPhase::PayloadFlush, &c.payload_flush),
            (CommitMetricPhase::RootPublish, &c.root_publish),
            (CommitMetricPhase::WitnessA, &c.witness_a),
            (CommitMetricPhase::WitnessB, &c.witness_b),
            (CommitMetricPhase::DeviceCommit, &c.device_commit),
            (CommitMetricPhase::TransactionCommit, &c.transaction_commit),
        ]
        .into_iter()
        .map(|(phase, timing)| PhaseSummary {
            phase,
            count: timing.count,
            errors: timing.errors,
            total_ns: timing.total_ns,
            max_ns: timing.max_ns,
        })
        .collect();
        Self {
            phases,
            histogram_phase: phase,
            histogram,
            write_calls: c.io.write_calls,
            write_requested_bytes: c.io.write_requested_bytes,
            write_completed_bytes: c.io.write_completed_bytes,
            write_errors: c.io.write_errors,
            flush_calls: c.io.flush_calls,
            flush_errors: c.io.flush_errors,
            data_flush_calls: c.io.data_flush_calls,
            all_flush_calls: c.io.all_flush_calls,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_counter_snapshot_fits_existing_control_reply_bound() {
        let mut status = CommitMetricsStatus::snapshot(Default::default(), Default::default());
        for phase in &mut status.phases {
            phase.count = u64::MAX;
            phase.errors = u64::MAX;
            phase.total_ns = u64::MAX;
            phase.max_ns = u64::MAX;
        }
        status.histogram.fill(u64::MAX);
        status.write_calls = u64::MAX;
        status.write_requested_bytes = u64::MAX;
        status.write_completed_bytes = u64::MAX;
        status.write_errors = u64::MAX;
        status.flush_calls = u64::MAX;
        status.flush_errors = u64::MAX;
        status.data_flush_calls = u64::MAX;
        status.all_flush_calls = u64::MAX;
        let reply = super::super::ControlReply {
            ok: true,
            phase: "serving".into(),
            group: "ff".repeat(32),
            generation: u64::MAX,
            handoff_token: None,
            error: None,
            s3: Some(
                "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
                    .parse()
                    .unwrap(),
            ),
            registry: None,
            nfs: None,
            auth: None,
            nfs_pairing: None,
            nfs_batching: None,
            commit_metrics: Some(status),
            frame_reads: None,
        };
        let encoded = serde_json::to_vec(&reply).unwrap();
        assert!(encoded.len() < 8192);
        let decoded: super::super::ControlReply = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            decoded.commit_metrics.unwrap().histogram,
            vec![u64::MAX; 64]
        );
    }
}
