#![forbid(unsafe_code)]
//! Point-in-time create saga, reverse compensation, crash resume, and idempotent delete saga.

use super::{StackBranchService, registry::StackRow};
use contracts::{
    branch::{AsOfPoint, BranchScope, CreateBranchReq, DeleteBranchReq},
    branch_stack::{
        CreateStackReq, MemberService, MemberSpec, STACK_SAGA_LEASE_MS, StackAuthContext,
        StackBranchError, StackBranchResult, StackMember, StackRef, StackState, authorize_all,
        generate_stack_ulid, required_create_permissions, stack_arn, stack_member_branch_id,
    },
    containers::Directory,
    table::TableName,
};
use model::Error;
use pool::MicroStoreShard;
use std::{collections::BTreeMap, sync::Arc};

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

        // Pre-flight existence check for every member before touching the registry.
        let mut unique_shards: BTreeMap<u32, Arc<MicroStoreShard>> = BTreeMap::new();
        for spec in &sorted_specs {
            let shard = self.resolve_existing_member_shard(spec)?;
            unique_shards.entry(shard.shard_id).or_insert(shard);
        }

        let now_ms = self.now_ms();
        let (as_of_ms, anchor_latest) = match req.as_of {
            AsOfPoint::Latest => (now_ms, true),
            AsOfPoint::TimestampMs(ts) => (ts, false),
            AsOfPoint::Generation(_) => {
                return Err(StackBranchError::InvalidArgument(
                    "stack branch requires AsOfPoint::Latest or AsOfPoint::TimestampMs".into(),
                ));
            }
        };

        let stack_id = generate_stack_ulid(now_ms)?;
        let mut members = Vec::with_capacity(sorted_specs.len());
        for (idx, spec) in sorted_specs.into_iter().enumerate() {
            let branch_id = stack_member_branch_id(&stack_id, spec.service, idx)?;
            members.push(StackMember {
                service: spec.service,
                resource: spec.resource,
                branch_id,
                base_timestamp_ms: as_of_ms,
                base_generation: 0,
            });
        }

        let stack = StackRef {
            stack_id,
            name: req.name.clone(),
            account: ctx.account.clone(),
            region: ctx.region.clone(),
            arn: stack_arn(&ctx.region, &ctx.account, &req.name),
            as_of_ms,
            state: StackState::Creating,
            step: 0,
            members,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            owner_principal: ctx.principal.clone(),
            error: None,
        };

        // Atomically claim the stack name; concurrent duplicates lose here with `StackExists`
        // before anchoring timestamps or touching any member shard.
        let row_etag = self.registry.insert_creating(&stack)?;

        // Anchor the exact shared point-in-time timestamp on every owning shard before step 0
        // so all members (and any crash-resumed later steps) resolve to the exact `as_of_ms`
        // generation and capture `\x82branch_hist/` pre-images for intervening `main` writes.
        if anchor_latest {
            for shard in unique_shards.values() {
                if let Err(err) = shard.branch_store().record_timestamp(as_of_ms) {
                    let msg = format!(
                        "anchor timestamp {as_of_ms} on shard {}: {err}",
                        shard.shard_id
                    );
                    return self.fail_and_compensate(stack, row_etag, 0, "anchor", msg);
                }
            }
        }

        self.drive_create_saga(stack, row_etag)
    }

    pub(super) fn resume_creating_row(&self, mut row: StackRow) -> StackBranchResult<StackRef> {
        row.stack.updated_at_ms = self.now_ms();
        let etag = self.registry.cas_update(&row.stack, row.row_etag)?;
        self.drive_create_saga(row.stack, etag)
    }

    fn drive_create_saga(
        &self,
        mut stack: StackRef,
        mut row_etag: u64,
    ) -> StackBranchResult<StackRef> {
        let total = stack.members.len();
        let start = (stack.step as usize).min(total);

        for idx in start..total {
            #[cfg(test)]
            if let Some(hook) = &self.fault_hook {
                match hook(idx, &stack.members[idx]) {
                    super::SagaFaultAction::Continue => {}
                    super::SagaFaultAction::FailMember(msg) => {
                        let label = member_label(&stack.members[idx]);
                        return self.fail_and_compensate(stack, row_etag, idx, &label, msg);
                    }
                    super::SagaFaultAction::SimulateCrash => {
                        return Err(StackBranchError::Internal(
                            "simulated process crash during stack create saga".into(),
                        ));
                    }
                }
            }

            let created = self.create_member_branch_idempotent(&stack.members[idx], stack.as_of_ms);
            match created {
                Ok((base_generation, base_timestamp_ms)) => {
                    stack.members[idx].base_generation = base_generation;
                    stack.members[idx].base_timestamp_ms = base_timestamp_ms;
                    stack.step = (idx + 1) as u32;
                    stack.updated_at_ms = self.now_ms();
                    row_etag = self.registry.cas_update(&stack, row_etag)?;
                }
                Err(msg) => {
                    let label = member_label(&stack.members[idx]);
                    return self.fail_and_compensate(stack, row_etag, idx, &label, msg);
                }
            }
        }

        stack.state = StackState::Ready;
        stack.updated_at_ms = self.now_ms();
        stack.error = None;
        let _ = self.registry.cas_update(&stack, row_etag)?;
        Ok(stack)
    }

    fn fail_and_compensate(
        &self,
        mut stack: StackRef,
        row_etag: u64,
        failed_idx: usize,
        member: &str,
        message: String,
    ) -> StackBranchResult<StackRef> {
        let upper = failed_idx.min(stack.members.len().saturating_sub(1));
        for idx in (0..=upper).rev() {
            if let Some(m) = stack.members.get(idx) {
                let _ = self.delete_member_branch_idempotent(m);
            }
        }
        stack.state = StackState::Failed;
        stack.updated_at_ms = self.now_ms();
        stack.error = Some(format!("{member}: {message}"));
        let _ = self.registry.cas_update(&stack, row_etag);
        Err(StackBranchError::MemberCreateFailed {
            member: member.to_owned(),
            message,
        })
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
                row.stack.updated_at_ms = now;
                let etag = self.registry.cas_update(&row.stack, row.row_etag)?;
                self.drive_delete_saga(row.stack, etag)
            }
            StackState::Deleting if lease_expired => {
                row.stack.updated_at_ms = now;
                let etag = self.registry.cas_update(&row.stack, row.row_etag)?;
                self.drive_delete_saga(row.stack, etag)
            }
            StackState::Creating if lease_expired => {
                row.stack.state = StackState::Deleting;
                row.stack.updated_at_ms = now;
                let etag = self.registry.cas_update(&row.stack, row.row_etag)?;
                self.drive_delete_saga(row.stack, etag)
            }
            state => Err(StackBranchError::StackBusy { state }),
        }
    }

    pub(super) fn resume_deleting_row(&self, mut row: StackRow) -> StackBranchResult<()> {
        row.stack.updated_at_ms = self.now_ms();
        let etag = self.registry.cas_update(&row.stack, row.row_etag)?;
        self.drive_delete_saga(row.stack, etag)
    }

    fn drive_delete_saga(&self, stack: StackRef, row_etag: u64) -> StackBranchResult<()> {
        for member in stack.members.iter().rev() {
            self.delete_member_branch_idempotent(member)?;
        }
        self.registry
            .cas_delete(&stack.account, &stack.name, row_etag)
    }

    fn create_member_branch_idempotent(
        &self,
        member: &StackMember,
        as_of_ms: u64,
    ) -> Result<(u64, u64), String> {
        let scope = member_scope(member.service, &member.resource);
        let shard = self
            .branch_router
            .shard_for_scope(&scope)
            .map_err(|e| format!("resolve shard: {e}"))?;
        let store = shard.branch_store();
        match store.get_branch(&member.branch_id) {
            Ok(existing) => return Ok((existing.base_generation, existing.base_timestamp_ms)),
            Err(Error::NotFound) => {}
            Err(err) => return Err(format!("lookup member branch: {err}")),
        }
        let req = CreateBranchReq {
            branch_id: member.branch_id.clone(),
            parent_branch: None,
            scope,
            as_of: Some(AsOfPoint::TimestampMs(as_of_ms)),
        };
        match store.create_branch(&req) {
            Ok(created) => Ok((created.base_generation, created.base_timestamp_ms)),
            Err(Error::Conflict(_)) => {
                let existing = store
                    .get_branch(&member.branch_id)
                    .map_err(|e| format!("re-read conflicting member branch: {e}"))?;
                Ok((existing.base_generation, existing.base_timestamp_ms))
            }
            Err(err) => Err(format!("create member branch: {err}")),
        }
    }

    fn delete_member_branch_idempotent(&self, member: &StackMember) -> StackBranchResult<()> {
        let scope = member_scope(member.service, &member.resource);
        let shard = match self.branch_router.shard_for_branch(&member.branch_id) {
            Ok(s) => s,
            Err(Error::NotFound) => match self.branch_router.shard_for_scope(&scope) {
                Ok(s) => s,
                Err(Error::NotFound) => return Ok(()),
                Err(e) => return Err(StackBranchError::Internal(format!("resolve shard: {e}"))),
            },
            Err(e) => return Err(StackBranchError::Internal(format!("locate branch: {e}"))),
        };
        let req = DeleteBranchReq {
            branch_id: member.branch_id.clone(),
        };
        match shard.branch_store().delete_branch(&req) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(err) => Err(StackBranchError::Internal(format!(
                "delete member branch '{}': {err}",
                member.branch_id
            ))),
        }
    }

    fn resolve_existing_member_shard(
        &self,
        spec: &MemberSpec,
    ) -> StackBranchResult<Arc<MicroStoreShard>> {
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
                self.branch_router
                    .router()
                    .shard_for_dataset_healthy(dataset)
                    .map_err(|e| StackBranchError::Internal(format!("bucket shard: {e}")))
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
                self.branch_router
                    .router()
                    .shard_for_key_healthy(&schema.id.0.to_be_bytes())
                    .map_err(|e| StackBranchError::Internal(format!("table shard: {e}")))
            }
            other => Err(StackBranchError::UnsupportedService(other)),
        }
    }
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
