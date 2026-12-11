//! Auto-index generation history and the durable fence around retirement.

use super::{catalog_port::GenerationActivation, runtime::AutoRagRuntime};
use contracts::{
    auto_rag::{BucketAutoIndexJobRecord, GenerationRetirement, auto_index_generation_retired},
    branch::{BranchId, BranchRef},
    table::{TableId, TableSchema},
};
use model::{Error, Result, log};
use table::auto_rag::AutoRagWorker;

/// The read-only branch operations needed by generation retirement.
pub trait AutoRagBranchReader: Send + Sync {
    fn list_branches(&self) -> Result<Vec<BranchRef>>;
    fn describe_binding(&self, branch: &BranchId, table: &str) -> Result<Option<TableId>>;
}

#[derive(Debug)]
enum RetirementDeferred {
    BranchHoldsGeneration(BranchId),
    BranchBindingsUnavailable(Error),
}

impl AutoRagRuntime {
    pub(super) fn drain_retired_generations(
        &self,
        job: &mut BucketAutoIndexJobRecord,
        now: u64,
    ) -> Result<usize> {
        let worker = self.zero_egress_worker();
        let catalog = self.catalog_port();
        let mut dropped = 0;
        for i in 0..job.retiring_generations.len() {
            let generation = job.retiring_generations[i].clone();
            if !generation.owned
                || generation.state == GenerationRetirement::Dropped
                || now < generation.drain_until_ms
            {
                continue;
            }
            checkpoint_retirement(&worker, job, i, GenerationRetirement::Retiring)?;

            // On retry, a missing table means the drop already committed. Keep the fence
            // while finishing manifest cleanup, even if a historical fork now exists.
            match catalog.get_table_by_id(generation.table_id) {
                Ok(_) => {
                    if generation.activated_at.is_some()
                        && let Err(reason) =
                            self.check_branch_bindings(&job.target_table, generation.table_id)
                    {
                        checkpoint_retirement(&worker, job, i, GenerationRetirement::Pending)?;
                        log::debug(
                            "auto_rag",
                            "generation retirement deferred",
                            &[
                                log::Field::str("bucket", &job.bucket),
                                log::Field::u64("generation", generation.generation),
                                match &reason {
                                    RetirementDeferred::BranchHoldsGeneration(branch) => {
                                        log::Field::display("holding_branch", branch)
                                    }
                                    RetirementDeferred::BranchBindingsUnavailable(error) => {
                                        log::Field::display("branch_read_error", error)
                                    }
                                },
                            ],
                        );
                        continue;
                    }
                    match catalog.delete_hidden_generation_table(generation.table_id) {
                        Ok(()) | Err(Error::NotFound) => {}
                        Err(err) => return Err(err),
                    }
                }
                Err(Error::NotFound) => {}
                Err(err) => return Err(err),
            }
            worker.delete_generation_manifests(&job.policy_id, generation.generation)?;
            checkpoint_retirement(&worker, job, i, GenerationRetirement::Dropped)?;
            dropped += 1;
        }
        Ok(dropped)
    }

    fn check_branch_bindings(
        &self,
        table: &str,
        table_id: TableId,
    ) -> std::result::Result<(), RetirementDeferred> {
        let unavailable = RetirementDeferred::BranchBindingsUnavailable;
        let reader = self
            .branch_reader
            .load_full()
            .and_then(|reader| reader.upgrade())
            .ok_or_else(|| {
                unavailable(Error::backend_message(
                    "auto-index branch reader unavailable",
                ))
            })?;
        for branch in reader.list_branches().map_err(unavailable)? {
            if reader
                .describe_binding(&branch.branch_id, table)
                .map_err(unavailable)?
                == Some(table_id)
            {
                return Err(RetirementDeferred::BranchHoldsGeneration(branch.branch_id));
            }
        }
        Ok(())
    }

    /// Resolve the generation binding for a fork timestamp from live Auto-RAG metadata
    /// without rejecting `Retiring` generations (used by retirement hold checks).
    pub(crate) fn branch_generation_binding(
        &self,
        table_name: Option<&str>,
        table_id: Option<TableId>,
        fork_as_of: u64,
    ) -> Result<Option<BranchGeneration>> {
        self.resolve_branch_generation(table_name, table_id, fork_as_of, |_| None)
    }

    fn resolve_branch_generation(
        &self,
        table_name: Option<&str>,
        table_id: Option<TableId>,
        fork_as_of: u64,
        fork_schema: impl FnOnce(&str) -> Option<Box<TableSchema>>,
    ) -> Result<Option<BranchGeneration>> {
        if self.enrolled {
            return Ok(None);
        }
        for job in self.zero_egress_worker().list_bucket_jobs()? {
            let pending_matches = job
                .pending_generation
                .as_ref()
                .is_some_and(|pending| table_id == Some(pending.table_id));
            if !job.owned
                || !(table_name == Some(job.target_table.as_str())
                    || table_id == Some(job.active_table_id)
                    || pending_matches
                    || job
                        .retiring_generations
                        .iter()
                        .any(|ret| table_id == Some(ret.table_id)))
            {
                continue;
            }
            let committed_pending = if let Some(pending) = &job.pending_generation {
                match self
                    .catalog_port()
                    .read_generation_activation(pending.table_id)
                {
                    GenerationActivation::NotActivated => None,
                    GenerationActivation::Activated(at) => Some((pending, at)),
                    GenerationActivation::Unavailable(error) => {
                        // The job can still refer to the old generation after the binding swap.
                        return fork_schema(&job.target_table)
                            .and_then(|schema| BranchGeneration::from_fork_schema(&job, schema))
                            .map(Some)
                            .ok_or_else(|| {
                                Error::ResourceExhausted(
                                    format!(
                                        "auto-index generation {} activation unavailable: {error}",
                                        pending.table_id.get()
                                    )
                                    .into(),
                                )
                            });
                    }
                }
            } else {
                None
            };
            let historical = job
                .retiring_generations
                .iter()
                .filter(|ret| ret.activated_at.is_some_and(|at| at <= fork_as_of))
                .max_by_key(|ret| (ret.activated_at, ret.generation));
            let (generation, id, state, is_historical) =
                if let Some((pending, pending_activated_at)) = committed_pending {
                    if fork_as_of >= pending_activated_at {
                        (
                            pending.generation,
                            pending.table_id,
                            GenerationRetirement::Pending,
                            false,
                        )
                    } else if fork_as_of >= job.activated_at {
                        (
                            job.active_generation,
                            job.active_table_id,
                            GenerationRetirement::Pending,
                            true,
                        )
                    } else if let Some(ret) = historical {
                        (ret.generation, ret.table_id, ret.state, true)
                    } else {
                        return Ok(None);
                    }
                } else if fork_as_of >= job.activated_at {
                    (
                        job.active_generation,
                        job.active_table_id,
                        GenerationRetirement::Pending,
                        false,
                    )
                } else if let Some(ret) = historical {
                    (ret.generation, ret.table_id, ret.state, true)
                } else {
                    return Ok(None);
                };
            return Ok(Some(BranchGeneration {
                id,
                generation,
                table: job.target_table,
                historical: is_historical,
                state,
                fork_schema: None,
            }));
        }
        Ok(None)
    }

    /// Resolve the generation for the branch's fork timestamp from live Auto-RAG metadata,
    /// failing closed when the selected generation has entered retirement or been dropped.
    pub(crate) fn branch_generation(
        &self,
        table_name: Option<&str>,
        table_id: Option<TableId>,
        fork_as_of: u64,
        fork_schema: impl FnOnce(&str) -> Option<Box<TableSchema>>,
    ) -> Result<Option<BranchGeneration>> {
        let Some(binding) =
            self.resolve_branch_generation(table_name, table_id, fork_as_of, fork_schema)?
        else {
            return Ok(None);
        };
        if binding.state != GenerationRetirement::Pending {
            return Err(binding.retired());
        }
        Ok(Some(binding))
    }
}

pub(crate) struct BranchGeneration {
    pub id: TableId,
    generation: u64,
    table: String,
    historical: bool,
    pub state: GenerationRetirement,
    pub fork_schema: Option<Box<TableSchema>>,
}

impl BranchGeneration {
    fn from_fork_schema(job: &BucketAutoIndexJobRecord, schema: Box<TableSchema>) -> Option<Self> {
        let id = schema.id;
        let (generation, state, historical) = if id == job.active_table_id {
            // Activation is unknown, so this table could already have been superseded.
            (job.active_generation, GenerationRetirement::Pending, true)
        } else if let Some(pending) = job.pending_generation.as_ref().filter(|p| p.table_id == id) {
            (pending.generation, GenerationRetirement::Pending, false)
        } else {
            let retired = job.retiring_generations.iter().find(|r| r.table_id == id)?;
            (retired.generation, retired.state, true)
        };
        Some(Self {
            id,
            generation,
            table: job.target_table.clone(),
            historical,
            state,
            fork_schema: Some(schema),
        })
    }

    fn retired(&self) -> Error {
        auto_index_generation_retired(&self.table, self.generation)
    }

    pub(crate) fn map_schema_error(&self, error: Error) -> Error {
        if self.historical && matches!(error, Error::NotFound) {
            self.retired()
        } else {
            error
        }
    }
}

fn checkpoint_retirement(
    worker: &AutoRagWorker,
    job: &mut BucketAutoIndexJobRecord,
    index: usize,
    state: GenerationRetirement,
) -> Result<()> {
    if job.retiring_generations[index].state != state {
        let mut next = job.clone();
        next.retiring_generations[index].state = state;
        worker.compare_and_put_bucket_job(job, &next)?;
        *job = next;
    }
    Ok(())
}
