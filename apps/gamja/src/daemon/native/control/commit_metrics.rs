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
pub struct ObjectStoreMetrics {
    pub memory_limit_bytes: usize,
    pub memory_peak_bytes: usize,
    pub commits: u64,
    pub flush_calls: u64,
}

impl ObjectStoreMetrics {
    pub(crate) fn snapshot(store: &volume::Store) -> Self {
        let commit = store.telemetry().commit;
        Self {
            memory_limit_bytes: store.limits().memory_bytes,
            memory_peak_bytes: store.budget_stats().peak_bytes,
            commits: commit.device_commit.count,
            flush_calls: commit.io.flush_calls,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct S3JournalLaneStatus {
    pub durable_proof_sequence: u64,
    pub checkpointed_proof_sequence: u64,
    pub pending_objects: usize,
}

impl From<pool::S3JournalLaneProgress> for S3JournalLaneStatus {
    fn from(progress: pool::S3JournalLaneProgress) -> Self {
        Self {
            durable_proof_sequence: progress.durable_proof_sequence,
            checkpointed_proof_sequence: progress.checkpointed_proof_sequence,
            pending_objects: progress.pending_objects,
        }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordination: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_store: Option<Box<CommitMetricsStatus>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nfs_store: Option<Box<CommitMetricsStatus>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_reused_approvals: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub files_reused_groups: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_inline_reuse_objects: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_inline_reuse_proofs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_journal_lanes: Option<[Option<S3JournalLaneStatus>; 2]>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub object_stores: std::collections::BTreeMap<u32, ObjectStoreMetrics>,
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
            coordination: None,
            block_store: None,
            nfs_store: None,
            files_reused_approvals: None,
            files_reused_groups: None,
            s3_inline_reuse_objects: None,
            s3_inline_reuse_proofs: None,
            s3_journal_lanes: None,
            object_stores: Default::default(),
        }
    }

    pub(crate) fn record_coordination(
        &mut self,
        store: &volume::Store,
        credits: Option<&contracts::admission::Credits>,
        block_owner: Option<&pool::block::NativeBlockShard>,
    ) -> model::Result<()> {
        use model::io::Class;
        use serde_json::json;
        use volume::device::{DeviceIoCounters, IoDomain, IoOp};

        let memory = store.budget_stats();
        let limits = store.limits();
        let queue = |sample: volume::transaction::CommitQueueStats| {
            let classes = Class::ALL
                .iter()
                .zip(sample.classes)
                .map(|(class, sample)| {
                    json!({"class":class.name(), "queued":sample.queued, "started":sample.started,
                "denied":sample.denied, "wait_ns":sample.wait_ns, "max_wait_ns":sample.max_wait_ns,
                "waiting":sample.waiting, "peak_waiting":sample.peak_waiting})
                })
                .collect::<Vec<_>>();
            json!({"enabled":sample.enabled,"waiting":sample.waiting,
                "peak_waiting":sample.peak_waiting,"classes":classes})
        };
        let counters = |sample: DeviceIoCounters| {
            json!({"operations":sample.operations,"failures":sample.failures,
                "requested_bytes":sample.requested_bytes,"completed_bytes":sample.completed_bytes,
                "waited":sample.waited,"wait_ns":sample.wait_ns,"max_wait_ns":sample.max_wait_ns,
                "service_ns":sample.service_ns,"wakeups":sample.wakeups,
                "reparks":sample.reparks,"blocked_by_durable":sample.blocked_by_durable})
        };
        let devices = store.device_io_stats()?.into_iter().map(|d| {
            let domain = match d.domain {
                IoDomain::LinuxBlock { major, minor } => format!("{major}:{minor}"),
                IoDomain::Unknown => "unknown".into(),
            };
            let durable = Class::ALL.map(|class| {
                [IoOp::Flush, IoOp::DurableWrite].map(|op| {
                    let sample = d.lane(class, op);
                    [sample.operations, sample.service_ns, sample.wait_ns]
                })
            });
            json!({"domain":domain,"max_inflight":d.max_inflight,"max_transfer_bytes":d.max_transfer_bytes,
                "max_inflight_bytes":d.max_inflight_bytes,"inflight":d.inflight,
                "inflight_bytes":d.inflight_bytes,"waiters":d.waiters,"peak_waiters":d.peak_waiters,
                "durable_busy_ns":d.durable_busy_ns,
                "peak_inflight":d.peak_inflight,"peak_inflight_bytes":d.peak_inflight_bytes,
                "by_class":d.by_class.map(counters),"by_op":d.by_op.map(counters),
                "durable_by_class":durable})
        }).collect::<Vec<_>>();
        let cold = block_owner.and_then(pool::block::NativeBlockShard::cold_stats);
        let reuse = block_owner.and_then(pool::block::NativeBlockShard::pipeline_reuse_status);
        let sector =
            block_owner.and_then(pool::block::NativeBlockShard::try_sector_publication_sequences);
        self.coordination = Some(json!({
            "class_order": Class::ALL.map(Class::name),
            "device_op_order": IoOp::ALL.map(IoOp::name),
            "device_durable_op_order": [IoOp::Flush.name(), IoOp::DurableWrite.name()],
            "device_durable_fields": ["operations", "service_ns", "wait_ns"],
            "node": credits.map(contracts::admission::Credits::stats),
            "commit":queue(store.commit_queue_stats()),
            "journal":queue(store.journal_queue_stats()),
            "block_cold_frames_published":cold.map(|stats| stats.frames_published),
            "block_cold_frames_reclaimed":cold.map(|stats| stats.frames_reclaimed),
            "block_ordered_checkpoint_preparations":block_owner.map(pool::block::NativeBlockShard::ordered_checkpoint_preparations),
            "block_sector_checkpoint":sector.map(|(durable_sequence, checkpointed_sequence)| json!({
                "durable_sequence":durable_sequence,
                "checkpointed_sequence":checkpointed_sequence,
            })),
            "block_pipeline_transitions":block_owner.map(pool::block::NativeBlockShard::pipeline_transitions),
            "block_pipeline_reuses":reuse.map(|status| status.cycles),
            "block_pipeline_prepared_reuse_windows":reuse.map(|status| status.prepared_windows),
            "block_pipeline_reuse":reuse.map(|status| json!({
                "retired_through":status.retired_through,
                "grants_since_open":status.grants,
                "last_start_unix_ns":status.last_start_unix_ns,
                "last_elapsed_ns":status.last_elapsed_ns,
                "last_moved_pages":status.last_moved_pages,
            })),
            "device":devices,
            "pool_id":super::hex(&store.id()),
            "memory":{"limit_bytes":limits.memory_bytes,
                "reserved_bytes":memory.used_bytes,"peak_bytes":memory.peak_bytes,
                "cache_bytes":memory.cache_bytes,"cache_limit_bytes":limits.cache_bytes,
                "max_read_views":limits.max_read_views,"max_write_waiters":limits.max_write_waiters,
                "max_result_bytes":limits.max_result_bytes},
        }));
        Ok(())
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
        status.s3_journal_lanes = Some(std::array::from_fn(|_| {
            Some(S3JournalLaneStatus {
                durable_proof_sequence: u64::MAX,
                checkpointed_proof_sequence: u64::MAX,
                pending_objects: usize::MAX,
            })
        }));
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
