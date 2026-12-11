#![forbid(unsafe_code)]
//! Point-in-time create saga, immutable shard snapshot anchoring, incarnation fencing,
//! durable retryable compensation, crash resume, and idempotent delete saga.

use super::{StackBranchService, registry::StackRow};
use contracts::{
    branch::{AsOfPoint, BranchScope, CreateBranchReq, DeleteBranchReq},
    branch_stack::{
        CreateStackReq, MemberService, MemberSpec, STACK_SAGA_LEASE_MS, StackAuthContext,
        StackBranchError, StackBranchResult, StackMember, StackRef, StackShardCut, StackState,
        authorize_all, generate_stack_ulid, required_create_permissions, stack_arn,
        stack_member_branch_id,
    },
    containers::Directory,
    table::TableName,
};
use model::Error;
use pool::{MicroStoreShard, branch::AnchorPhase};
use std::{collections::BTreeSet, sync::Arc};

/// Resolved pre-flight placement and stable resource identity for a stack member.
struct ResolvedMember {
    shard_id: u32,
    resource_id: String,
}

impl StackBranchService {
    pub(super) fn execute_create(
        &self,
        ctx: &StackAuthContext,
        req: CreateStackReq,
    ) -> StackBranchResult<StackRef> {
        req.validate()?;
        let perms = required_create_permissions(ctx, &req);
        authorize_all(self.authorizer.as_ref(), ctx, &perms)?;

        // Canonicalize member ordering so steps and branch IDs are deterministic.
        let mut sorted_specs = req.members;
        sorted_specs.sort();

        // Pre-flight existence & stable-identity resolution before touching the registry.
        let mut resolved = Vec::with_capacity(sorted_specs.len());
        let mut unique_shard_ids = BTreeSet::new();
        for spec in &sorted_specs {
            let member = self.resolve_existing_member(spec)?;
            unique_shard_ids.insert(member.shard_id);
            resolved.push(member);
        }

        let now_ms = self.now_ms();
        let (requested_ts_ms, initial_as_of_ms) = match req.as_of {
            AsOfPoint::Latest => (0u64, now_ms),
            AsOfPoint::TimestampMs(ts) => (ts, ts),
            AsOfPoint::Generation(_) => {
                return Err(StackBranchError::InvalidArgument(
                    "stack branch requires AsOfPoint::Latest or AsOfPoint::TimestampMs".into(),
                ));
            }
        };

        let stack_id = generate_stack_ulid(now_ms)?;
        let mut members = Vec::with_capacity(sorted_specs.len());
        for (idx, (spec, res)) in sorted_specs.into_iter().zip(resolved).enumerate() {
            let branch_id = stack_member_branch_id(&stack_id, spec.service, idx)?;
            members.push(StackMember {
                service: spec.service,
                resource: spec.resource,
                shard_id: res.shard_id,
                resource_id: res.resource_id,
                branch_id,
                base_timestamp_ms: initial_as_of_ms,
                base_generation: 0,
            });
        }

        let shard_cuts: Vec<StackShardCut> = unique_shard_ids
            .into_iter()
            .map(|shard_id| StackShardCut {
                shard_id,
                anchored: false,
                base_generation: 0,
                base_timestamp_ms: requested_ts_ms,
            })
            .collect();

        let stack = StackRef {
            stack_id,
            name: req.name.clone(),
            account: ctx.account.clone(),
            region: ctx.region.clone(),
            arn: stack_arn(&ctx.region, &ctx.account, &req.name),
            as_of_ms: initial_as_of_ms,
            state: StackState::Creating,
            step: 0,
            members,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            owner_principal: ctx.principal.clone(),
            error: None,
        };

        let mut row = StackRow {
            stack,
            row_etag: 1,
            lease_epoch: 1,
            shard_cuts,
        };

        // Atomically claim the stack name; concurrent duplicates lose here with `StackExists`
        // before anchoring or touching any member shard.
        row.row_etag = self.registry.insert_creating(&row)?;
        self.drive_create_saga(row)
    }

    pub(super) fn resume_creating_row(&self, mut row: StackRow) -> StackBranchResult<StackRef> {
        row.lease_epoch = row.lease_epoch.saturating_add(1);
        row.stack.updated_at_ms = self.now_ms();
        row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
        self.drive_create_saga(row)
    }

    pub(super) fn resume_compensating_row(&self, mut row: StackRow) -> StackBranchResult<StackRef> {
        row.lease_epoch = row.lease_epoch.saturating_add(1);
        row.stack.updated_at_ms = self.now_ms();
        row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
        self.drive_compensate_saga(row)
    }

    fn ensure_lease_active(&self, row: &StackRow) -> StackBranchResult<()> {
        if self.now_ms() >= row.stack.updated_at_ms.saturating_add(STACK_SAGA_LEASE_MS) {
            return Err(StackBranchError::StackBusy {
                state: row.stack.state,
            });
        }
        Ok(())
    }

    fn drive_create_saga(&self, mut row: StackRow) -> StackBranchResult<StackRef> {
        let total = row.stack.members.len();
        let start = (row.stack.step as usize).min(total);

        // Phase 1: Establish (or idempotently re-fence under the new lease_epoch) immutable
        // shard snapshot cuts for every owning shard BEFORE creating any member branches.
        if start < total {
            for cut_idx in 0..row.shard_cuts.len() {
                self.ensure_lease_active(&row)?;
                let shard_id = row.shard_cuts[cut_idx].shard_id;

                #[cfg(test)]
                if let Some(hook) = &self.fault_hook {
                    match hook(super::SagaFaultPoint::AnchorShard(shard_id)) {
                        super::SagaFaultAction::Continue => {}
                        super::SagaFaultAction::Fail(msg) => {
                            return self.enter_compensation(row, "anchor", msg);
                        }
                        super::SagaFaultAction::SimulateCrash => {
                            return Err(StackBranchError::Internal(
                                "simulated process crash during stack anchor phase".into(),
                            ));
                        }
                    }
                }

                let shard = match self.healthy_shard_by_id(shard_id) {
                    Ok(s) => s,
                    Err(msg) => return self.enter_compensation(row, "anchor", msg),
                };
                let cut = &row.shard_cuts[cut_idx];
                let as_of = if cut.anchored {
                    AsOfPoint::Generation(cut.base_generation)
                } else if cut.base_timestamp_ms != 0 {
                    AsOfPoint::TimestampMs(cut.base_timestamp_ms)
                } else {
                    AsOfPoint::Latest
                };

                match shard.branch_store().anchor_snapshot_cut(
                    &row.stack.stack_id,
                    as_of,
                    Some(row.stack.as_of_ms),
                    row.lease_epoch,
                ) {
                    Ok(anchor) => {
                        let was_anchored = row.shard_cuts[cut_idx].anchored;
                        let expected_gen = row.shard_cuts[cut_idx].base_generation;
                        if was_anchored && anchor.base_generation != expected_gen {
                            return self.enter_compensation(
                                row,
                                "anchor",
                                format!(
                                    "shard {shard_id} anchored generation mismatch ({} != {expected_gen})",
                                    anchor.base_generation,
                                ),
                            );
                        }
                        row.shard_cuts[cut_idx].anchored = true;
                        row.shard_cuts[cut_idx].base_generation = anchor.base_generation;
                        row.shard_cuts[cut_idx].base_timestamp_ms = anchor.base_timestamp_ms;
                        if !was_anchored {
                            row.stack.updated_at_ms = self.now_ms();
                            row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
                        }
                    }
                    Err(Error::Conflict(_)) => {
                        return Err(StackBranchError::StackBusy {
                            state: row.stack.state,
                        });
                    }
                    Err(err) => {
                        return self.enter_compensation(
                            row,
                            "anchor",
                            format!("anchor shard {shard_id}: {err}"),
                        );
                    }
                }
            }
        }

        // Phase 2: Create each member branch fenced by `(stack_id, lease_epoch)` at its shard's
        // immutable anchored generation, verifying stable `(resource_id, shard_id)` identity.
        for idx in start..total {
            self.ensure_lease_active(&row)?;

            #[cfg(test)]
            if let Some(hook) = &self.fault_hook {
                match hook(super::SagaFaultPoint::CreateMember(
                    idx,
                    &row.stack.members[idx],
                )) {
                    super::SagaFaultAction::Continue => {}
                    super::SagaFaultAction::Fail(msg) => {
                        let label = member_label(&row.stack.members[idx]);
                        return self.enter_compensation(row, &label, msg);
                    }
                    super::SagaFaultAction::SimulateCrash => {
                        return Err(StackBranchError::Internal(
                            "simulated process crash during stack create saga".into(),
                        ));
                    }
                }
            }

            let member = row.stack.members[idx].clone();
            let label = member_label(&member);
            if let Err(msg) = self.verify_member_identity(&member) {
                return self.enter_compensation(row, &label, msg);
            }
            let Some(cut) = row
                .shard_cuts
                .iter()
                .find(|c| c.shard_id == member.shard_id && c.anchored)
            else {
                return self.enter_compensation(
                    row,
                    &label,
                    format!("missing anchored cut for shard {}", member.shard_id),
                );
            };
            let cut_gen = cut.base_generation;

            match self.create_member_branch_fenced(
                &member,
                &row.stack.stack_id,
                row.lease_epoch,
                cut_gen,
            ) {
                Ok((base_generation, base_timestamp_ms)) => {
                    row.stack.members[idx].base_generation = base_generation;
                    row.stack.members[idx].base_timestamp_ms = base_timestamp_ms;
                    row.stack.step = (idx + 1) as u32;
                    row.stack.updated_at_ms = self.now_ms();
                    row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
                }
                Err(MemberMutationErr::Fenced) => {
                    return Err(StackBranchError::StackBusy {
                        state: row.stack.state,
                    });
                }
                Err(MemberMutationErr::Failed(msg)) => {
                    return self.enter_compensation(row, &label, msg);
                }
            }
        }

        // Phase 3: All member branches now hold their own `\x82branch_pin/` entries.
        // Release shard anchors idempotently, then transition `Creating -> Ready`.
        self.ensure_lease_active(&row)?;
        self.release_all_anchors(&row)?;
        row.stack.state = StackState::Ready;
        row.stack.updated_at_ms = self.now_ms();
        row.stack.error = None;
        row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
        Ok(row.stack)
    }

    fn enter_compensation(
        &self,
        mut row: StackRow,
        member: &str,
        message: String,
    ) -> StackBranchResult<StackRef> {
        row.stack.state = StackState::Compensating;
        row.stack.error = Some(format!("{member}: {message}"));
        row.lease_epoch = row.lease_epoch.saturating_add(1);
        row.stack.updated_at_ms = self.now_ms();
        row.row_etag = self.registry.cas_update(&row, row.row_etag)?;

        self.drive_compensate_saga(row)?;
        Err(StackBranchError::MemberCreateFailed {
            member: member.to_owned(),
            message,
        })
    }

    fn drive_compensate_saga(&self, mut row: StackRow) -> StackBranchResult<StackRef> {
        // Fence all shard anchors to `Compensating` at `row.lease_epoch` BEFORE deleting member
        // branches so any slow in-flight `Creating` worker is rejected atomically.
        self.fence_all_anchors(&row, AnchorPhase::Compensating)?;

        for idx in (0..row.stack.members.len()).rev() {
            self.ensure_lease_active(&row)?;
            let member = &row.stack.members[idx];

            #[cfg(test)]
            if let Some(hook) = &self.fault_hook {
                match hook(super::SagaFaultPoint::CompensateDelete(idx, member)) {
                    super::SagaFaultAction::Continue => {}
                    super::SagaFaultAction::Fail(msg) => {
                        return Err(StackBranchError::Internal(format!(
                            "compensation delete '{}': {msg}",
                            member.branch_id
                        )));
                    }
                    super::SagaFaultAction::SimulateCrash => {
                        return Err(StackBranchError::Internal(
                            "simulated process crash during stack compensation".into(),
                        ));
                    }
                }
            }

            self.delete_member_branch_fenced(
                member,
                &row.stack.stack_id,
                row.lease_epoch,
                AnchorPhase::Compensating,
            )?;
        }

        // Release shard anchors only after every member branch deletion is confirmed.
        self.release_all_anchors(&row)?;

        // Transition `Compensating -> Failed` only after all cleanup succeeded.
        row.stack.state = StackState::Failed;
        row.stack.updated_at_ms = self.now_ms();
        row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
        Ok(row.stack)
    }

    pub(super) fn execute_delete(&self, account: &str, name: &str) -> StackBranchResult<()> {
        let Some(mut row) = self.registry.get(account, name)? else {
            return Err(StackBranchError::StackNotFound(name.to_owned()));
        };
        let now = self.now_ms();
        let lease_expired = now >= row.stack.updated_at_ms.saturating_add(STACK_SAGA_LEASE_MS);
        match row.stack.state {
            StackState::Ready | StackState::Failed => {
                row.stack.state = StackState::Deleting;
                row.lease_epoch = row.lease_epoch.saturating_add(1);
                row.stack.updated_at_ms = now;
                row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
                self.drive_delete_saga(row)
            }
            StackState::Deleting | StackState::Creating | StackState::Compensating
                if lease_expired =>
            {
                row.stack.state = StackState::Deleting;
                row.lease_epoch = row.lease_epoch.saturating_add(1);
                row.stack.updated_at_ms = now;
                row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
                self.drive_delete_saga(row)
            }
            state => Err(StackBranchError::StackBusy { state }),
        }
    }

    pub(super) fn resume_deleting_row(&self, mut row: StackRow) -> StackBranchResult<()> {
        row.lease_epoch = row.lease_epoch.saturating_add(1);
        row.stack.updated_at_ms = self.now_ms();
        row.row_etag = self.registry.cas_update(&row, row.row_etag)?;
        self.drive_delete_saga(row)
    }

    fn drive_delete_saga(&self, row: StackRow) -> StackBranchResult<()> {
        self.fence_all_anchors(&row, AnchorPhase::Deleting)?;

        for (idx, member) in row.stack.members.iter().enumerate().rev() {
            #[cfg(not(test))]
            let _ = idx;
            self.ensure_lease_active(&row)?;

            #[cfg(test)]
            if let Some(hook) = &self.fault_hook {
                match hook(super::SagaFaultPoint::DeleteMember(idx, member)) {
                    super::SagaFaultAction::Continue => {}
                    super::SagaFaultAction::Fail(msg) => {
                        return Err(StackBranchError::Internal(format!(
                            "delete member '{}': {msg}",
                            member.branch_id
                        )));
                    }
                    super::SagaFaultAction::SimulateCrash => {
                        return Err(StackBranchError::Internal(
                            "simulated process crash during stack delete saga".into(),
                        ));
                    }
                }
            }

            self.delete_member_branch_fenced(
                member,
                &row.stack.stack_id,
                row.lease_epoch,
                AnchorPhase::Deleting,
            )?;
        }

        self.release_all_anchors(&row)?;
        self.registry.cas_delete(
            &row.stack.account,
            &row.stack.name,
            &row.stack.stack_id,
            row.row_etag,
        )
    }

    fn fence_all_anchors(&self, row: &StackRow, phase: AnchorPhase) -> StackBranchResult<()> {
        for cut in &row.shard_cuts {
            let shard = self
                .healthy_shard_by_id(cut.shard_id)
                .map_err(StackBranchError::Internal)?;
            match shard.branch_store().fence_snapshot_anchor(
                &row.stack.stack_id,
                row.lease_epoch,
                phase,
            ) {
                Ok(_) => {}
                Err(Error::Conflict(_)) => {
                    return Err(StackBranchError::StackBusy {
                        state: row.stack.state,
                    });
                }
                Err(err) => {
                    return Err(StackBranchError::Internal(format!(
                        "fence anchor shard {}: {err}",
                        cut.shard_id
                    )));
                }
            }
        }
        Ok(())
    }

    fn release_all_anchors(&self, row: &StackRow) -> StackBranchResult<()> {
        for cut in &row.shard_cuts {
            let shard = self
                .healthy_shard_by_id(cut.shard_id)
                .map_err(StackBranchError::Internal)?;
            match shard
                .branch_store()
                .release_snapshot_anchor(&row.stack.stack_id, row.lease_epoch)
            {
                Ok(()) => {}
                Err(Error::Conflict(_)) => {
                    return Err(StackBranchError::StackBusy {
                        state: row.stack.state,
                    });
                }
                Err(err) => {
                    return Err(StackBranchError::Internal(format!(
                        "release anchor shard {}: {err}",
                        cut.shard_id
                    )));
                }
            }
        }
        Ok(())
    }

    fn create_member_branch_fenced(
        &self,
        member: &StackMember,
        stack_id: &str,
        lease_epoch: u64,
        base_generation: u64,
    ) -> Result<(u64, u64), MemberMutationErr> {
        let shard = self
            .healthy_shard_by_id(member.shard_id)
            .map_err(MemberMutationErr::Failed)?;
        let req = CreateBranchReq {
            branch_id: member.branch_id.clone(),
            parent_branch: None,
            scope: member_scope(member.service, &member.resource),
            as_of: Some(AsOfPoint::Generation(base_generation)),
        };
        match shard
            .branch_store()
            .fenced_create_branch(&req, stack_id, lease_epoch)
        {
            Ok(created) => Ok((created.base_generation, created.base_timestamp_ms)),
            Err(Error::Conflict(_)) => Err(MemberMutationErr::Fenced),
            Err(err) => Err(MemberMutationErr::Failed(format!(
                "create member branch: {err}"
            ))),
        }
    }

    fn delete_member_branch_fenced(
        &self,
        member: &StackMember,
        stack_id: &str,
        lease_epoch: u64,
        phase: AnchorPhase,
    ) -> StackBranchResult<()> {
        let shard = self
            .healthy_shard_by_id(member.shard_id)
            .map_err(StackBranchError::Internal)?;
        let req = DeleteBranchReq {
            branch_id: member.branch_id.clone(),
        };
        match shard
            .branch_store()
            .fenced_delete_branch(&req, stack_id, lease_epoch, phase)
        {
            Ok(()) => Ok(()),
            Err(Error::Conflict(_)) => Err(StackBranchError::StackBusy {
                state: match phase {
                    AnchorPhase::Compensating => StackState::Compensating,
                    AnchorPhase::Deleting => StackState::Deleting,
                    AnchorPhase::Active => StackState::Creating,
                },
            }),
            Err(err) => Err(StackBranchError::Internal(format!(
                "delete member branch '{}': {err}",
                member.branch_id
            ))),
        }
    }

    fn healthy_shard_by_id(&self, shard_id: u32) -> Result<Arc<MicroStoreShard>, String> {
        let shard = self
            .branch_router
            .router()
            .shard_by_id(shard_id)
            .ok_or_else(|| format!("persisted shard {shard_id} is missing from router"))?;
        if shard.is_fenced() {
            return Err(format!("persisted shard {shard_id} is fenced"));
        }
        Ok(shard)
    }

    fn verify_member_identity(&self, member: &StackMember) -> Result<(), String> {
        let spec = MemberSpec::new(member.service, &member.resource);
        let current = self
            .resolve_existing_member(&spec)
            .map_err(|e| format!("verify member '{}': {e}", member.resource))?;
        if current.resource_id != member.resource_id {
            return Err(format!(
                "member '{}' identity changed (planned '{}', current '{}')",
                member.resource, member.resource_id, current.resource_id
            ));
        }
        if current.shard_id != member.shard_id {
            return Err(format!(
                "member '{}' shard routing changed (planned shard {}, current shard {})",
                member.resource, member.shard_id, current.shard_id
            ));
        }
        Ok(())
    }

    fn resolve_existing_member(&self, spec: &MemberSpec) -> StackBranchResult<ResolvedMember> {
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

enum MemberMutationErr {
    Fenced,
    Failed(String),
}

fn member_scope(service: MemberService, resource: &str) -> BranchScope {
    match service {
        MemberService::S3 => BranchScope::Bucket(resource.to_owned()),
        MemberService::Table | MemberService::Vector => BranchScope::Table(resource.to_owned()),
        MemberService::Rdb | MemberService::Kv => BranchScope::Namespace(resource.to_owned()),
    }
}

fn member_label(member: &StackMember) -> String {
    format!("{}:{}", member.service, member.resource)
}
