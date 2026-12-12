//! Micro-batched SPFresh query fusion (GEMV -> GEMM) with 0-wait low-concurrency bypass.

#![forbid(unsafe_code)]

use parking_lot::{Condvar, Mutex};
use std::{
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};

pub use super::batch::{BatchQuery, search_spfresh_batch, search_spfresh_batch_with_rerank};
use super::{
    CentroidDirectory, PostingListId,
    cascade::CascadeStats,
    list::PostingList,
    loader::PostingListLoader,
    search::{ProbePlan, SearchHit, SearchParams, SearchScratch, SpfreshSearchCtx, search_planned},
};
use crate::{Error, Result};

/// Configuration for [`MicroBatchFusion`] concurrent query coalescing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicroBatchConfig {
    /// Maximum queries dispatched together (`1..=32`, default `32`). Use `1` to disable fusion.
    pub max_batch_size: usize,
    /// Time in microseconds a queued leader can wait to fill the batch (default `350`).
    /// A full batch dispatches immediately. Use `0` to dispatch the available queries immediately.
    pub batch_window_us: u64,
}

impl Default for MicroBatchConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 32,
            batch_window_us: 350,
        }
    }
}

impl MicroBatchConfig {
    /// Validates micro-batch configuration invariants fail-closed.
    pub fn validate(&self) -> Result<()> {
        if self.max_batch_size == 0 || self.max_batch_size > 32 {
            return Err(Error::InvalidArgument(
                "max_batch_size must be in 1..=32".into(),
            ));
        }
        Ok(())
    }
}

/// Telemetry counters recorded by [`MicroBatchFusion`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MicroBatchStats {
    /// Queries accepted by the scheduler.
    pub total_queries: u64,
    /// Queries dispatched individually, including queued batches of one.
    pub bypassed_count: u64,
    /// Dispatched batches containing at least two queries.
    pub fused_batches: u64,
    /// Queries dispatched in fused batches.
    pub fused_queries: u64,
}

type BatchItemResult = Result<(Vec<SearchHit>, usize, CascadeStats)>;

struct PendingRequest {
    ticket: u64,
    plan: Result<super::search::QueuedPlan>,
    allow_id: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
}

struct QueueState {
    in_flight: bool,
    next_ticket: u64,
    waiting: VecDeque<PendingRequest>,
    completed: model::IntHashMap<u64, BatchItemResult>,
    stats: MicroBatchStats,
}

struct SlotGuard<'a> {
    state: &'a Mutex<QueueState>,
    cv: &'a Condvar,
    active: bool,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self.state.lock();
            guard.in_flight = false;
            self.cv.notify_all();
        }
    }
}

/// Thread-safe coalescer that dispatches queued queries within the configured cap and wait window.
/// A query arriving at an idle scheduler runs immediately. Queued queries dispatch together up to
/// the cap, and batches of at least two queries use fused execution.
pub struct MicroBatchFusion {
    config: MicroBatchConfig,
    state: Mutex<QueueState>,
    cv: Condvar,
}

impl Default for MicroBatchFusion {
    fn default() -> Self {
        Self {
            config: MicroBatchConfig::default(),
            state: Mutex::new(QueueState {
                in_flight: false,
                next_ticket: 0,
                waiting: VecDeque::new(),
                completed: model::IntHashMap::default(),
                stats: MicroBatchStats::default(),
            }),
            cv: Condvar::new(),
        }
    }
}

impl MicroBatchFusion {
    /// Creates a [`MicroBatchFusion`] scheduler after validating `config`.
    pub fn new(config: MicroBatchConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            ..Self::default()
        })
    }

    /// Returns the active micro-batch configuration.
    pub fn config(&self) -> MicroBatchConfig {
        self.config
    }

    /// Returns a snapshot of accumulated [`MicroBatchStats`].
    pub fn stats(&self) -> MicroBatchStats {
        let guard = self.state.lock();
        guard.stats
    }

    /// Executes an unfiltered search reading raw vectors directly from loaded `PostingList`s.
    pub fn search<L>(
        &self,
        dir: &CentroidDirectory,
        query: &[f32],
        params: SearchParams,
        candidate_lists: Option<&[PostingListId]>,
        load_list: L,
    ) -> BatchItemResult
    where
        L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    {
        let loader = PostingListLoader::new(dir.config.dim, load_list);
        self.search_with_rerank(
            SpfreshSearchCtx {
                dir,
                query,
                params,
                candidate_lists,
            },
            None,
            |list_id| loader.load(list_id),
            |targets, out_f32| loader.fetch_rerank(targets, out_f32),
        )
    }

    /// Executes a search through the micro-batch scheduler with an external `rerank_fetch`.
    ///
    /// When the execution slot is free and no other query is queued, bypasses batch waiting
    /// immediately (`0us` wait, `bypassed_count += 1`).
    pub fn search_with_rerank<L, R>(
        &self,
        ctx: SpfreshSearchCtx<'_>,
        allow_id: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
        load_list: L,
        rerank_fetch: R,
    ) -> BatchItemResult
    where
        L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
        R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
    {
        self.schedule(ctx.dir, ctx.plan(), allow_id, load_list, rerank_fetch)
    }

    /// Schedule an already validated query without rescoring its centroids.
    pub fn search_planned<L, R>(
        &self,
        plan: ProbePlan<'_>,
        allow_id: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
        load_list: L,
        rerank_fetch: R,
    ) -> BatchItemResult
    where
        L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
        R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
    {
        self.schedule(plan.ctx.dir, Ok(plan), allow_id, load_list, rerank_fetch)
    }

    // Keep validation failures in the queue so every member of a failed
    // fused batch receives the same error and the slot is released normally.
    fn schedule<L, R>(
        &self,
        dir: &CentroidDirectory,
        plan: Result<ProbePlan<'_>>,
        allow_id: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
        load_list: L,
        rerank_fetch: R,
    ) -> BatchItemResult
    where
        L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
        R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
    {
        let mut guard = self.state.lock();
        if !guard.in_flight && guard.waiting.is_empty() {
            guard.in_flight = true;
            guard.stats.total_queries += 1;
            guard.stats.bypassed_count += 1;
            drop(guard);

            let _slot_guard = SlotGuard {
                state: &self.state,
                cv: &self.cv,
                active: true,
            };
            let mut scratch = SearchScratch::new();
            return search_planned(
                plan?,
                |id| allow_id.as_ref().is_none_or(|f| f(id)),
                load_list,
                rerank_fetch,
                &mut scratch,
            );
        }

        let ticket = guard.next_ticket;
        guard.next_ticket = guard.next_ticket.wrapping_add(1);
        guard.stats.total_queries += 1;
        guard.waiting.push_back(PendingRequest {
            ticket,
            plan: plan.map(Into::into),
            allow_id,
        });
        self.cv.notify_all();

        loop {
            if let Some(result) = guard.completed.remove(&ticket) {
                return result;
            }
            if !guard.in_flight && guard.waiting.front().is_some_and(|r| r.ticket == ticket) {
                guard.in_flight = true;
                if self.config.batch_window_us > 0
                    && guard.waiting.len() < self.config.max_batch_size
                {
                    let deadline =
                        Instant::now() + Duration::from_micros(self.config.batch_window_us);
                    while guard.waiting.len() < self.config.max_batch_size {
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        let wait_res = self
                            .cv
                            .wait_for(&mut guard, deadline.saturating_duration_since(now));
                        if wait_res.timed_out() {
                            break;
                        }
                    }
                }
                let take_n = guard.waiting.len().min(self.config.max_batch_size).max(1);
                let batch: Vec<PendingRequest> = guard.waiting.drain(..take_n).collect();
                if batch.len() == 1 {
                    guard.stats.bypassed_count += 1;
                } else {
                    guard.stats.fused_batches += 1;
                    guard.stats.fused_queries += batch.len() as u64;
                }
                drop(guard);

                let mut slot_guard = SlotGuard {
                    state: &self.state,
                    cv: &self.cv,
                    active: true,
                };
                let batch_res = execute_batch(dir, &batch, load_list, rerank_fetch);
                let mut guard = self.state.lock();
                let leader_res = match batch_res {
                    Ok(mut items) => {
                        let mut iter = items.drain(..);
                        let first = iter
                            .next()
                            .ok_or(Error::Corruption("empty micro-batch result".into()));
                        for (req, item) in batch[1..].iter().zip(iter) {
                            guard.completed.insert(req.ticket, Ok(item));
                        }
                        first
                    }
                    Err(err) => {
                        for req in &batch[1..] {
                            guard.completed.insert(req.ticket, Err(err.duplicate()));
                        }
                        Err(err)
                    }
                };
                guard.in_flight = false;
                slot_guard.active = false;
                self.cv.notify_all();
                return leader_res;
            }
            self.cv.wait(&mut guard);
        }
    }
}

fn execute_batch<L, R>(
    dir: &CentroidDirectory,
    batch: &[PendingRequest],
    load_list: L,
    rerank_fetch: R,
) -> Result<Vec<(Vec<SearchHit>, usize, CascadeStats)>>
where
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    let plans = batch
        .iter()
        .map(|req| {
            let plan = req.plan.as_ref().map_err(Error::duplicate)?.bind(dir)?;
            Ok(super::batch::PlannedQuery {
                plan,
                allow_id: req
                    .allow_id
                    .as_deref()
                    .map(|f| f as &(dyn Fn(u64) -> bool + Sync)),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    super::batch::execute_plans(dir, plans, load_list, rerank_fetch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DistanceMetric, QuantizerKind, spfresh::SpfreshConfig};

    const QUERY: &[f32] = &[0.0];

    #[test]
    fn validates_batch_size_bounds() {
        for max_batch_size in [1, 32] {
            let config = MicroBatchConfig {
                max_batch_size,
                batch_window_us: 0,
            };
            assert_eq!(MicroBatchFusion::new(config).unwrap().config(), config);
        }

        for max_batch_size in [0, 33] {
            let config = MicroBatchConfig {
                max_batch_size,
                batch_window_us: 0,
            };
            assert!(matches!(
                MicroBatchFusion::new(config),
                Err(Error::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn batch_cap_limits_fusion_and_counts_singletons() {
        for (max_batch_size, bypassed_count, fused_batches, fused_queries) in
            [(1, 3, 0, 0), (2, 1, 1, 2), (3, 0, 1, 3)]
        {
            let fusion = MicroBatchFusion::new(MicroBatchConfig {
                max_batch_size,
                batch_window_us: 0,
            })
            .unwrap();
            let results = run_queued_searches(&fusion, &[QUERY; 3]);

            assert!(results.iter().all(Result::is_ok));
            assert_eq!(
                fusion.stats(),
                MicroBatchStats {
                    total_queries: 3,
                    bypassed_count,
                    fused_batches,
                    fused_queries,
                }
            );
        }
    }

    #[test]
    fn window_expiry_dispatches_an_underfull_batch() {
        let fusion = MicroBatchFusion::new(MicroBatchConfig {
            max_batch_size: 4,
            batch_window_us: 1,
        })
        .unwrap();
        let results = run_queued_searches(&fusion, &[QUERY; 2]);

        assert!(results.iter().all(Result::is_ok));
        assert_eq!(
            fusion.stats(),
            MicroBatchStats {
                total_queries: 2,
                bypassed_count: 0,
                fused_batches: 1,
                fused_queries: 2,
            }
        );
    }

    #[test]
    fn failed_fused_batch_delivers_errors_and_releases_the_slot() {
        let fusion = MicroBatchFusion::new(MicroBatchConfig {
            max_batch_size: 2,
            batch_window_us: 0,
        })
        .unwrap();
        let results = run_queued_searches(&fusion, &[&[], QUERY, QUERY]);

        assert!(matches!(results[0], Err(Error::InvalidArgument(_))));
        assert!(matches!(results[1], Err(Error::InvalidArgument(_))));
        assert!(results[2].is_ok());
        assert_eq!(
            fusion.stats(),
            MicroBatchStats {
                total_queries: 3,
                bypassed_count: 1,
                fused_batches: 1,
                fused_queries: 2,
            }
        );
    }

    #[test]
    fn fused_backend_failure_preserves_kind_and_message_for_every_request() {
        let fusion = MicroBatchFusion::new(MicroBatchConfig {
            max_batch_size: 3,
            batch_window_us: 0,
        })
        .unwrap();
        let mut dir = empty_directory();
        dir.entries.push(crate::spfresh::DirEntry {
            list_id: 73,
            version: 1,
            count: 1,
            centroid: QUERY.to_vec(),
        });
        dir.next_list_id = 74;
        let results = run_queued(&fusion, &[QUERY; 3], &dir, |id| {
            Err(Error::backend_message(format!(
                "archive shard {id} unavailable"
            )))
        });

        assert_eq!(fusion.stats().fused_batches, 1);
        assert_eq!(fusion.stats().fused_queries, 3);
        for result in results {
            let Err(Error::Backend(source)) = result else {
                panic!("expected backend failure, got {result:?}");
            };
            assert_eq!(source.to_string(), "archive shard 73 unavailable");
        }
    }

    fn empty_directory() -> CentroidDirectory {
        CentroidDirectory::new(SpfreshConfig::new(
            QUERY.len(),
            DistanceMetric::L2,
            QuantizerKind::RaBitQ4,
        ))
        .unwrap()
    }

    fn run_queued_searches(fusion: &MicroBatchFusion, queries: &[&[f32]]) -> Vec<BatchItemResult> {
        run_queued(fusion, queries, &empty_directory(), |_| {
            panic!("empty directory should not load a posting list")
        })
    }

    fn run_queued(
        fusion: &MicroBatchFusion,
        queries: &[&[f32]],
        dir: &CentroidDirectory,
        load_list: impl Fn(PostingListId) -> Result<Arc<PostingList>> + Sync,
    ) -> Vec<BatchItemResult> {
        std::thread::scope(|scope| {
            // Hold the execution slot until every request has joined the queue in order.
            fusion.state.lock().in_flight = true;
            let slot = SlotGuard {
                state: &fusion.state,
                cv: &fusion.cv,
                active: true,
            };
            let mut handles = Vec::new();
            for (index, &query) in queries.iter().enumerate() {
                let loader = &load_list;
                handles.push(scope.spawn(move || {
                    fusion.search(dir, query, SearchParams::new(1, 1), None, loader)
                }));

                let mut state = fusion.state.lock();
                fusion.cv.wait_while_for(
                    &mut state,
                    |state| state.waiting.len() <= index,
                    Duration::from_secs(10),
                );
                assert_eq!(state.waiting.len(), index + 1);
            }
            drop(slot);

            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        })
    }
}
