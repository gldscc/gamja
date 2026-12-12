use super::*;
use crate::{
    DistanceMetric, QuantizerKind,
    spfresh::{
        CentroidDirectory, DirEntry, MicroBatchFusion, PostingList, PostingListAppendScratch,
        SpfreshConfig,
        batch::{PlannedQuery, execute_plans},
    },
};
use std::{cell::Cell, sync::Arc, time::Instant};

thread_local! {
    pub(crate) static DISTANCES: Cell<usize> = const { Cell::new(0) };
    pub(crate) static SELECTIONS: Cell<usize> = const { Cell::new(0) };
}

fn counts() -> (usize, usize) {
    (SELECTIONS.replace(0), DISTANCES.replace(0))
}

fn directory() -> CentroidDirectory {
    let mut dir = CentroidDirectory::new(SpfreshConfig::new(
        4,
        DistanceMetric::L2,
        QuantizerKind::RaBitQ4,
    ))
    .unwrap();
    dir.entries = (1..=1024)
        .rev()
        .map(|list_id| DirEntry {
            list_id,
            version: 1,
            count: 512,
            centroid: vec![if list_id == 997 { 1.0 } else { 0.0 }; 4],
        })
        .collect();
    dir
}

#[test]
fn filter_boundaries_and_invalid_requests() {
    let dir = directory();
    let mut ctx = SpfreshSearchCtx::new(&dir, &[1.0; 4], SearchParams::new(1, usize::MAX));
    ctx.candidate_lists = Some(&[]);
    assert!(ctx.plan().unwrap().list_ids().is_empty());
    ctx.candidate_lists = Some(&[931, 997, 37, 37]);
    assert_eq!(ctx.plan().unwrap().list_ids(), &[997, 37, 931]);
    ctx.candidate_lists = Some(&[37, 4097]);
    assert!(matches!(ctx.plan(), Err(Error::InvalidArgument(_))));
    ctx.candidate_lists = None;
    ctx.params.nprobe = 0;
    assert!(ctx.plan().is_err());
    ctx.params.k = 0;
    assert!(ctx.plan().unwrap().list_ids().is_empty());
    ctx.query = &[1.0];
    assert!(ctx.plan().is_err());
}

#[test]
fn queued_plan_reuses_only_its_own_revision_metric_and_directory() {
    let mut dir = directory();
    let mut ctx = SpfreshSearchCtx::new(&dir, &[1.0; 4], SearchParams::new(1, 1));
    ctx.candidate_lists = Some(&[997, 881]);
    let queued = QueuedPlan::from(ctx.plan().unwrap());
    assert_eq!(queued.bind(&dir).unwrap().list_ids(), &[997]);
    assert_eq!(counts(), (1, 2));
    dir.global_version += 1;
    dir.entry_mut(881).unwrap().centroid.fill(1.0);
    assert_eq!(queued.bind(&dir).unwrap().list_ids(), &[881]);
    assert_eq!(counts(), (1, 2));
    let queued = QueuedPlan::from(queued.bind(&dir).unwrap());
    counts();
    dir.config.metric = DistanceMetric::Dot;
    queued.bind(&dir).unwrap();
    assert_eq!(counts(), (1, 2));
    let other = dir.clone();
    let queued = QueuedPlan::from(queued.bind(&dir).unwrap());
    counts();
    queued.bind(&other).unwrap();
    assert_eq!(counts(), (1, 2));
}

#[test]
fn prefetch_and_scoring_share_order_and_one_selection_per_query() {
    let dir = directory();
    let sparse: Vec<_> = (1..=16).rev().map(|n| n * 43).chain([997, 43]).collect();
    let mut scratch = PostingListAppendScratch::new();
    let mut lists = model::IntHashMap::default();
    for id in (1..=15).chain(sparse.iter().copied()) {
        let centroid = dir.entry(id).unwrap().centroid.clone();
        let mut list = PostingList::new(&dir.config, id, 1, centroid);
        for i in 0..512 {
            list.append_vector_with_scratch(
                u64::from(id) * 512 + i,
                1,
                0,
                &[0.25; 4],
                &mut scratch,
            )
            .unwrap();
        }
        lists.insert(id, Arc::new(list));
    }

    for candidates in [None, Some(sparse.as_slice())] {
        let mut ctx = SpfreshSearchCtx::new(&dir, &[1.0; 4], SearchParams::new(3, 16));
        ctx.candidate_lists = candidates;
        let expected: Vec<_> = std::iter::once(997)
            .chain((1..=15).map(|n| if candidates.is_some() { 43 * n } else { n }))
            .collect();
        let distances = if candidates.is_some() { 17 } else { 1024 };
        let mut reference = None;
        for mode in ["serial", "parallel", "fused"] {
            let started = Instant::now();
            let plan = ctx.plan().unwrap();
            assert_eq!(plan.list_ids(), expected);
            let mut loaded = Vec::new();
            let load = |id| {
                loaded.push(id);
                Ok(Arc::clone(&lists[&id]))
            };
            let fetch = |_: &[(PostingListId, usize, u64)], out: &mut [f32]| {
                out.fill(0.25);
                Ok(())
            };
            let results = match mode {
                "serial" => vec![
                    exec::search_spfresh_with_cascade_inner(
                        plan,
                        |_| true,
                        load,
                        fetch,
                        &mut SearchScratch::new(),
                        false,
                    )
                    .unwrap(),
                ],
                "parallel" => vec![
                    MicroBatchFusion::default()
                        .search_planned(plan, None, load, fetch)
                        .unwrap(),
                ],
                _ => {
                    let queued = [
                        QueuedPlan::from(plan),
                        QueuedPlan::from(ctx.plan().unwrap()),
                    ];
                    let plans = queued
                        .iter()
                        .map(|q| PlannedQuery {
                            plan: q.bind(&dir).unwrap(),
                            allow_id: None,
                        })
                        .collect();
                    execute_plans(&dir, plans, load, fetch).unwrap()
                }
            };
            eprintln!(
                "{mode} distances={distances} elapsed={:?}",
                started.elapsed()
            );
            assert_eq!(loaded, expected);
            assert_eq!(counts(), (results.len(), distances * results.len()));
            for (hits, probed, _) in results {
                assert_eq!(probed, 16);
                assert_eq!(hits.len(), 3);
                assert_eq!(&hits, reference.get_or_insert_with(|| hits.clone()));
            }
        }
    }
}

#[test]
fn fused_queries_with_opposite_rankings_share_loads_and_keep_score_order() {
    let dir = directory();
    let make_plan = |query| {
        SpfreshSearchCtx {
            dir: &dir,
            query,
            params: SearchParams::new(1, 2),
            candidate_lists: Some(&[37, 997]),
        }
        .plan()
        .unwrap()
    };
    let first = parking_lot::Mutex::new(Vec::new());
    let second = parking_lot::Mutex::new(Vec::new());
    let record_first = |id| {
        first.lock().push(id);
        false
    };
    let record_second = |id| {
        second.lock().push(id);
        false
    };
    let plans = vec![
        PlannedQuery {
            plan: make_plan(&[1.0; 4]),
            allow_id: Some(&record_first),
        },
        PlannedQuery {
            plan: make_plan(&[0.0; 4]),
            allow_id: Some(&record_second),
        },
    ];
    let mut loads = Vec::new();
    execute_plans(
        &dir,
        plans,
        |id| {
            loads.push(id);
            let mut list =
                PostingList::new(&dir.config, id, 1, dir.entry(id).unwrap().centroid.clone());
            list.append_vector(u64::from(id), 1, 0, &[0.2; 4])?;
            Ok(Arc::new(list))
        },
        |_, _| panic!("all records filtered"),
    )
    .unwrap();
    assert_eq!(loads, [997, 37]);
    assert_eq!(first.into_inner(), [997, 37]);
    assert_eq!(second.into_inner(), [37, 997]);
    assert_eq!(counts(), (2, 4));
}
