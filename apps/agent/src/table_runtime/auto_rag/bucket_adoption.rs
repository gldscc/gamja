//! Establish generation-zero ownership for an already indexed legacy bucket policy.

use super::{bucket_toggle::unowned_table, runtime::AutoRagRuntime};
use contracts::{
    auto_rag::{AutoRagPolicy, BucketAutoIndexJobRecord},
    table::{AttributeValue, GetItemReq, KeyScalar, TableKey, TableSchema},
};
use model::{Result, time::now_ms};

impl AutoRagRuntime {
    /// The caller holds the process and policy write locks and has checked exclusive use of the name.
    pub(super) fn adopt_legacy_bucket_job(
        &self,
        policy: &AutoRagPolicy,
        schema: &TableSchema,
    ) -> Result<BucketAutoIndexJobRecord> {
        if schema.name != policy.target_table || schema.is_platform_managed() {
            return Err(unowned_table(&policy.target_table));
        }
        let worker = self.zero_egress_worker();

        // The metadata belongs to this policy already. Rebuild it from the manifests so
        // objects no longer present in the source bucket can also prove ownership.
        worker.seed_legacy_bucket_doc_metadata(policy)?;
        let mut after = None;
        loop {
            let page = worker.list_indexed_docs_page(&policy.policy_id, 0, after.as_deref(), 64)?;
            if page.is_empty() {
                return Err(unowned_table(&policy.target_table));
            }
            for (object_key, _) in page {
                if let Some(record) = worker.get_index_record(
                    &policy.policy_id,
                    &policy.source_bucket,
                    &object_key,
                )? {
                    for (pk, sk) in record.chunk_item_keys {
                        let row = self
                            .with_table_target(|target| {
                                target.get_item(&GetItemReq {
                                    table_id: schema.id,
                                    key: TableKey {
                                        pk: KeyScalar::String(pk),
                                        sk: Some(KeyScalar::String(sk)),
                                    },
                                    consistent_read: true,
                                    projection_expr: None,
                                    expr_attr_names: Default::default(),
                                })
                            })?
                            .item;
                        if row.is_some_and(|item| {
                            [
                                ("policy_id", &policy.policy_id),
                                ("bucket", &policy.source_bucket),
                                ("object_key", &object_key),
                            ].into_iter().all(|(name, expected)| {
                                matches!(item.get(name), Some(AttributeValue::S(value)) if value == expected)
                            })
                        }) {
                            let now = now_ms();
                            return Ok(BucketAutoIndexJobRecord {
                                bucket: policy.source_bucket.clone(),
                                policy_id: policy.policy_id.clone(),
                                target_table: policy.target_table.clone(),
                                active_generation: 0,
                                active_table_id: schema.id,
                                active_provider_fingerprint: policy.provider_fingerprint(),
                                backfill_cursor_after_key: None,
                                backfill_done: true,
                                backfill_indexed: worker.stats(&policy.policy_id)?.indexed_objects,
                                backfill_pending: 0,
                                backfill_failed: 0,
                                pending_generation: None,
                                retiring_generations: Vec::new(),
                                last_reconciled_ms: None,
                                updated_at_ms: now,
                            });
                        }
                    }
                }
                after = Some(object_key);
            }
        }
    }
}
