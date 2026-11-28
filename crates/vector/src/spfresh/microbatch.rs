//! Micro-batched SPFresh query fusion (GEMV -> GEMM) with 0-wait low-concurrency bypass.

#![forbid(unsafe_code)]

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

pub use super::batch::{BatchQuery, search_spfresh_batch, search_spfresh_batch_with_rerank};
use super::{
    CentroidDirectory, PostingListId,
    cascade::CascadeStats,
    list::PostingList,
    search::{SearchHit, SearchParams, SearchScratch, search_spfresh_with_cascade},
};
use crate::{Error, Result};

/// Configuration for [`MicroBatchFusion`] concurrent query coalescing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicroBatchConfig {
    /// Maximum queries fused into a single GEMM batch (`1..=32`, default `32`).
    pub max_batch_size: usize,
    /// Minimum coalesced batch threshold when waiters queue (`1..=max_batch_size`, default `2`).
    pub min_batch_size: usize,
    /// Micro-batch coalescing window in microseconds when waiters exist (default `350`).
    pub batch_window_us: u64,
}

impl Default for MicroBatchConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 32,
            min_batch_size: 2,
            batch_window_us: 350,
        }
    }
}

impl MicroBatchConfig {
    /// Validates micro-batch configuration invariants fail-closed.
    pub fn validate(&self) -> Result<()> {
        if self.max_batch_size == 0 || self.max_batch_size > 32 {
            return Err(Error::InvalidArgument("max_batch_size must be in 1..=32"));
        }
        if self.min_batch_size == 0 || self.min_batch_size > self.max_batch_size {
            return Err(Error::InvalidArgument(
                "min_batch_size must be in 1..=max_batch_size",
            ));
        }
        Ok(())
    }
}

/// Telemetry counters recorded by [`MicroBatchFusion`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MicroBatchStats {
    pub total_queries: u64,
    pub bypassed_count: u64,
    pub fused_batches: u64,
    pub fused_queries: u64,
}

type BatchItemResult = Result<(Vec<SearchHit>, usize, CascadeStats)>;

struct PendingRequest {
    ticket: u64,
    query: Vec<f32>,
    params: SearchParams,
    candidate_lists: Option<Vec<PostingListId>>,
    allow_id: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
}

struct QueueState {
    in_flight: bool,
    next_ticket: u64,
    waiting: VecDeque<PendingRequest>,
    completed: HashMap<u64, BatchItemResult>,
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
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.in_flight = false;
            self.cv.notify_all();
        }
    }
}

/// Thread-safe micro-batch coalescer fusing concurrent queries (`2..=32` within `350us`)
/// into GEMM batches while bypassing single-query low-concurrency calls with `0us` delay.
pub struct MicroBatchFusion {
    config: MicroBatchConfig,
    state: Mutex<QueueState>,
    cv: Condvar,
}

/// Alias matching scheduler naming conventions.
pub type FusionScheduler = MicroBatchFusion;

impl Default for MicroBatchFusion {
    fn default() -> Self {
        Self {
            config: MicroBatchConfig::default(),
            state: Mutex::new(QueueState {
                in_flight: false,
                next_ticket: 0,
                waiting: VecDeque::new(),
                completed: HashMap::new(),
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
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.stats
    }

    /// Executes an unfiltered search reading raw vectors directly from loaded `PostingList`s.
    pub fn search<L>(
        &self,
        dir: &CentroidDirectory,
        query: &[f32],
        params: SearchParams,
        candidate_lists: Option<&[PostingListId]>,
        mut load_list: L,
    ) -> BatchItemResult
    where
        L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    {
        let dim = dir.config.dim;
        let loaded_lists: RefCell<HashMap<PostingListId, Arc<PostingList>>> =
            RefCell::new(HashMap::new());
        self.search_with_rerank(
            dir,
            query,
            params,
            candidate_lists,
            None,
            |list_id| {
                let list = load_list(list_id)?;
                loaded_lists.borrow_mut().insert(list_id, Arc::clone(&list));
                Ok(list)
            },
            |targets, out_f32| {
                let lists = loaded_lists.borrow();
                for (idx, &(list_id, slot, record_id)) in targets.iter().enumerate() {
                    let list = lists.get(&list_id).ok_or(Error::NotFound)?;
                    if list.record_ids.get(slot) != Some(&record_id) {
                        return Err(Error::Corruption(format!(
                            "rerank slot mismatch for list {list_id} slot {slot}"
                        )));
                    }
                    list.extract_raw_f32(slot, &mut out_f32[idx * dim..(idx + 1) * dim])?;
                }
                Ok(())
            },
        )
    }

    /// Executes a search through the micro-batch scheduler with an external `rerank_fetch`.
    ///
    /// When the execution slot is free and no other query is queued, bypasses batch waiting
    /// immediately (`0us` wait, `bypassed_count += 1`).
    #[allow(clippy::too_many_arguments)]
    pub fn search_with_rerank<L, R>(
        &self,
        dir: &CentroidDirectory,
        query: &[f32],
        params: SearchParams,
        candidate_lists: Option<&[PostingListId]>,
        allow_id: Option<Arc<dyn Fn(u64) -> bool + Send + Sync>>,
        load_list: L,
        rerank_fetch: R,
    ) -> BatchItemResult
    where
        L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
        R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
    {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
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
            return search_spfresh_with_cascade(
                dir,
                query,
                params,
                candidate_lists,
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
            query: query.to_vec(),
            params,
            candidate_lists: candidate_lists.map(|s| s.to_vec()),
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
                        let (next_g, wait_res) = self
                            .cv
                            .wait_timeout(guard, deadline - now)
                            .unwrap_or_else(|e| e.into_inner());
                        guard = next_g;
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
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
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
                            guard
                                .completed
                                .insert(req.ticket, Err(clone_error_lossy(&err)));
                        }
                        Err(err)
                    }
                };
                guard.in_flight = false;
                slot_guard.active = false;
                self.cv.notify_all();
                return leader_res;
            }
            guard = self.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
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
    let filters: Vec<Option<&(dyn Fn(u64) -> bool + Sync)>> = batch
        .iter()
        .map(|req| {
            req.allow_id
                .as_ref()
                .map(|arc| arc.as_ref() as &(dyn Fn(u64) -> bool + Sync))
        })
        .collect();
    let queries: Vec<BatchQuery<'_>> = batch
        .iter()
        .zip(filters.iter())
        .map(|(req, &allow_id)| BatchQuery {
            query: &req.query,
            params: req.params,
            candidate_lists: req.candidate_lists.as_deref(),
            allow_id,
        })
        .collect();
    search_spfresh_batch_with_rerank(dir, &queries, load_list, rerank_fetch)
}

fn clone_error_lossy(err: &Error) -> Error {
    match err {
        Error::Unauthorized => Error::Unauthorized,
        Error::InvalidArgument(msg) => Error::InvalidArgument(msg),
        Error::NotFound => Error::NotFound,
        Error::Conflict(msg) => Error::Conflict(msg.clone()),
        Error::Corruption(msg) => Error::Corruption(msg.clone()),
        Error::ResourceExhausted(msg) => Error::ResourceExhausted(msg.clone()),
        Error::OutcomeUnknown(msg) => Error::OutcomeUnknown(msg.clone()),
        Error::Io(io_err) => Error::Io(std::io::Error::new(io_err.kind(), io_err.to_string())),
        Error::Backend(inner) => Error::Corruption(format!("micro-batch backend error: {inner}")),
    }
}
