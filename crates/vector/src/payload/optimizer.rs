//! Cost-based query plan optimizer selecting between exact pre-filtering
//! (`PreFilterExact`) and IVF/SPFresh bitmap post-filtering (`PostFilterIvfBitmap`).

#![forbid(unsafe_code)]

use super::{DocBitset, DocIdSet, PayloadIndex, PayloadPredicate};
use crate::{Error, Result};

/// Execution strategy chosen by the cost-based payload filter optimizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterExecutionPlan {
    /// Low selectivity / small candidate set: scan exact matching doc IDs directly.
    PreFilterExact,
    /// High selectivity / large candidate set: probe IVF/SPFresh with O(1) bitmap filtering.
    PostFilterIvfBitmap,
}

/// Threshold configuration controlling [`plan_filter`] strategy selection.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OptimizerConfig {
    /// Selectivity fraction (`matched / total_docs`) strictly below which `PreFilterExact` wins.
    pub prefilter_selectivity_threshold: f64,
    /// Absolute matched document count at or below which `PreFilterExact` wins regardless of fraction.
    pub prefilter_max_docs: usize,
}

impl Default for OptimizerConfig {
    fn default() -> Self {
        Self {
            prefilter_selectivity_threshold: 0.05,
            prefilter_max_docs: 256,
        }
    }
}

impl OptimizerConfig {
    /// Validates threshold bounds fail-closed.
    pub fn validate(&self) -> Result<()> {
        if !self.prefilter_selectivity_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.prefilter_selectivity_threshold)
        {
            return Err(Error::InvalidArgument(
                "prefilter_selectivity_threshold must be in 0.0..=1.0".into(),
            ));
        }
        Ok(())
    }
}

/// Optimizer output containing the chosen execution plan, selectivity metrics, and matching docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFilter {
    pub plan: FilterExecutionPlan,
    pub matched_count: usize,
    pub total_docs: usize,
    pub selectivity_bps: u32,
    pub matches: DocIdSet,
}

impl PlannedFilter {
    /// Materializes matching document IDs as a dense [`DocBitset`].
    pub fn into_bitset(self) -> DocBitset {
        self.matches.into_bitset()
    }

    /// Returns matching document IDs as a sorted `Vec<u32>`.
    pub fn to_sorted_ids(&self) -> Vec<u32> {
        self.matches.to_sorted_vec()
    }

    /// Consumes the plan, reusing its sorted document ID buffer when present.
    pub fn into_sorted_ids(self) -> Vec<u32> {
        self.matches.into_sorted_vec()
    }
}

/// Evaluates `predicate` against `index`, computes selectivity (`matched / total_docs`),
/// and selects [`FilterExecutionPlan::PreFilterExact`] vs [`FilterExecutionPlan::PostFilterIvfBitmap`].
pub fn plan_filter(
    index: &PayloadIndex,
    predicate: &PayloadPredicate,
    config: OptimizerConfig,
) -> Result<PlannedFilter> {
    config.validate()?;
    let matches = index.evaluate(predicate)?;
    Ok(plan_matches(matches, index.total_docs(), config))
}

fn plan_matches(matches: DocIdSet, total_docs: usize, config: OptimizerConfig) -> PlannedFilter {
    let matched_count = matches.len();
    let selectivity = if total_docs == 0 {
        0.0
    } else {
        (matched_count as f64) / (total_docs as f64)
    };
    let selectivity_bps = ((selectivity * 10_000.0).round().clamp(0.0, 10_000.0)) as u32;

    let plan = if total_docs == 0
        || matched_count <= config.prefilter_max_docs
        || selectivity < config.prefilter_selectivity_threshold
    {
        FilterExecutionPlan::PreFilterExact
    } else {
        FilterExecutionPlan::PostFilterIvfBitmap
    };

    let normalized_matches = match plan {
        FilterExecutionPlan::PreFilterExact => DocIdSet::Sorted(matches.into_sorted_vec()),
        FilterExecutionPlan::PostFilterIvfBitmap => DocIdSet::Bitset(matches.into_bitset()),
    };

    PlannedFilter {
        plan,
        matched_count,
        total_docs,
        selectivity_bps,
        matches: normalized_matches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::PayloadValue;

    #[test]
    fn exact_plan_reuses_sorted_allocation() {
        // Non-empty vectors with spare capacity make a clone detectable even
        // if an allocator happens to reuse an earlier freed address.
        for (count, total_docs) in [(1, 1), (256, 1_000), (257, 6_000)] {
            let mut ids = Vec::with_capacity(count * 2);
            ids.extend(0..count as u32);
            let allocation = (ids.as_ptr(), ids.capacity());

            let planned = plan_matches(
                DocIdSet::from_sorted(ids),
                total_docs,
                OptimizerConfig::default(),
            );
            assert_eq!(planned.plan, FilterExecutionPlan::PreFilterExact);
            let DocIdSet::Sorted(ids) = &planned.matches else {
                panic!("exact plan must use sorted IDs");
            };
            assert_eq!((ids.as_ptr(), ids.capacity()), allocation);
            let ids = planned.into_sorted_ids();
            assert_eq!((ids.as_ptr(), ids.capacity()), allocation);
            assert!(ids.iter().copied().eq(0..count as u32));
        }
    }

    #[test]
    fn planner_normalizes_sorted_and_bitset_sources_identically() {
        let cfg = OptimizerConfig {
            prefilter_selectivity_threshold: 0.25,
            prefilter_max_docs: 2,
        };
        use FilterExecutionPlan::{PostFilterIvfBitmap, PreFilterExact};
        for (ids, total_docs, plan, bps) in [
            (vec![], 0, PreFilterExact, 0),
            (vec![], 10, PreFilterExact, 0),
            (vec![0, u32::MAX], 2, PreFilterExact, 10_000),
            (vec![0, 63, 64], 13, PreFilterExact, 2_308),
            (vec![0, 63, 64], 12, PostFilterIvfBitmap, 2_500),
            (
                vec![0, 63, 64, 16_777_216, u32::MAX],
                100,
                PreFilterExact,
                500,
            ),
        ] {
            let sorted = plan_matches(DocIdSet::from_sorted(ids.clone()), total_docs, cfg);
            let bitset = plan_matches(
                DocIdSet::from_bitset(DocBitset::from_sorted_ids(&ids)),
                total_docs,
                cfg,
            );
            assert_eq!(sorted, bitset);
            assert_eq!(
                (
                    bitset.plan,
                    bitset.matched_count,
                    bitset.total_docs,
                    bitset.selectivity_bps
                ),
                (plan, ids.len(), total_docs, bps),
            );
            let normalized = bitset.into_sorted_ids();
            assert_eq!(normalized, ids);
            // Bitset materialization reserves only the matching ID count.
            assert_eq!(normalized.capacity(), normalized.len());
            assert_eq!(sorted.into_sorted_ids(), ids);
        }
    }

    #[test]
    fn invalid_optimizer_config_and_predicate_fail_closed() {
        let mut index = PayloadIndex::new();
        index
            .upsert_doc(0, &[("tier", PayloadValue::Keyword("rare".into()))])
            .unwrap();
        let predicate = PayloadPredicate::Eq {
            attribute: "tier".into(),
            value: PayloadValue::Keyword("rare".into()),
        };
        for threshold in [f64::NAN, -0.1, 1.1] {
            let cfg = OptimizerConfig {
                prefilter_selectivity_threshold: threshold,
                ..OptimizerConfig::default()
            };
            assert!(matches!(
                plan_filter(&index, &predicate, cfg),
                Err(Error::InvalidArgument(_))
            ));
        }
        let invalid = PayloadPredicate::BoolEq {
            attribute: "tier".into(),
            value: true,
        };
        assert!(matches!(
            plan_filter(&index, &invalid, OptimizerConfig::default()),
            Err(Error::InvalidArgument(_))
        ));
    }
}
