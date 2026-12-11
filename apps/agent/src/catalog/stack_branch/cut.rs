#![forbid(unsafe_code)]
//! Resolve member placement and persistable generations for one stack cut.

use super::StackBranchService;
use contracts::{
    branch::AsOfPoint,
    branch_stack::{MemberService, MemberSpec, StackBranchError, StackBranchResult, StackShardCut},
    containers::Directory,
    table::TableName,
};
use model::Error;
use std::collections::BTreeSet;

/// Resolved pre-flight placement and stable resource identity for a stack member.
pub(super) struct ResolvedMember {
    pub(super) shard_id: u32,
    pub(super) resource_id: String,
}

impl StackBranchService {
    pub(super) fn plan_shard_cuts(
        &self,
        point: AsOfPoint,
        ids: BTreeSet<u32>,
    ) -> StackBranchResult<(u64, Vec<StackShardCut>)> {
        if matches!(point, AsOfPoint::Generation(_)) {
            return Err(StackBranchError::InvalidArgument(
                "stack branch requires AsOfPoint::Latest or AsOfPoint::TimestampMs".into(),
            ));
        }
        let stores = ids
            .iter()
            .map(|&id| {
                self.healthy_shard_by_id(id)
                    .map(|shard| shard.branch_store())
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(StackBranchError::Internal)?;
        let cut_error =
            |err: Error| StackBranchError::Internal(format!("resolve stack cut: {err}"));
        let (timestamp_ms, generations) = if let AsOfPoint::TimestampMs(timestamp_ms) = point {
            let generations = stores
                .iter()
                .map(|store| store.resolve_as_of(point))
                .collect::<model::Result<Vec<_>>>()
                .map_err(cut_error)?;
            (timestamp_ms, generations)
        } else {
            for store in &stores {
                store.prepare_stack_cut().map_err(cut_error)?;
            }
            let mut vector = None;
            for _ in 0..3 {
                let sample = || {
                    stores
                        .iter()
                        .map(|store| store.sample_stack_cut())
                        .collect::<model::Result<Option<Vec<_>>>>()
                        .map_err(cut_error)
                };
                let Some(before) = sample()? else {
                    continue;
                };
                // The two passes bracket this instant on every shard. Any mutation
                // changes the store generation or the approval publication sequence.
                let timestamp_ms = self.now_ms();
                if sample()?.as_ref() == Some(&before) {
                    vector = Some((
                        timestamp_ms,
                        before.into_iter().map(|sample| sample.generation).collect(),
                    ));
                    break;
                }
            }
            vector.ok_or_else(|| {
                StackBranchError::Internal("shards changed during stack cut capture".into())
            })?
        };
        Ok((
            timestamp_ms,
            ids.into_iter()
                .zip(generations)
                .map(|(shard_id, base_generation)| StackShardCut {
                    shard_id,
                    anchored: false,
                    base_generation,
                    base_timestamp_ms: timestamp_ms,
                })
                .collect(),
        ))
    }

    pub(super) fn resolve_existing_member(
        &self,
        spec: &MemberSpec,
    ) -> StackBranchResult<ResolvedMember> {
        match spec.service {
            MemberService::S3 => {
                let dataset = match self.catalog.bucket(&spec.resource) {
                    Ok(ds) => ds,
                    Err(Error::NotFound) => {
                        return Err(StackBranchError::MemberNotFound {
                            service: spec.service,
                            resource: spec.resource.clone(),
                        });
                    }
                    Err(err) => {
                        return Err(StackBranchError::Internal(format!(
                            "lookup bucket '{}': {err}",
                            spec.resource
                        )));
                    }
                };
                let shard = self
                    .branch_router
                    .router()
                    .shard_for_dataset_healthy(dataset)
                    .map_err(|e| StackBranchError::Internal(format!("bucket shard: {e}")))?;
                Ok(ResolvedMember {
                    shard_id: shard.shard_id,
                    resource_id: format!("dataset:{}", dataset.0),
                })
            }
            MemberService::Table | MemberService::Vector => {
                let table_name = TableName::parse(&spec.resource).map_err(|e| {
                    StackBranchError::InvalidArgument(format!(
                        "invalid table name '{}': {e}",
                        spec.resource
                    ))
                })?;
                let schema = match self.table_router.get_table_schema_by_name(&table_name) {
                    Ok(s) => s,
                    Err(Error::NotFound) => {
                        return Err(StackBranchError::MemberNotFound {
                            service: spec.service,
                            resource: spec.resource.clone(),
                        });
                    }
                    Err(err) => {
                        return Err(StackBranchError::Internal(format!(
                            "lookup table '{}': {err}",
                            spec.resource
                        )));
                    }
                };
                let shard = self
                    .branch_router
                    .router()
                    .shard_for_key_healthy(&schema.id.0.to_be_bytes())
                    .map_err(|e| StackBranchError::Internal(format!("table shard: {e}")))?;
                Ok(ResolvedMember {
                    shard_id: shard.shard_id,
                    resource_id: format!("table:{}", schema.id.0),
                })
            }
            other => Err(StackBranchError::UnsupportedService(other)),
        }
    }
}
