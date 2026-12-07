//! Binary wire encoders and decoders for Hybrid, PayloadPredicate, and Multi-Vector RPCs.

use super::{Reader, Writer};
use crate::table::{
    dto::MAX_VECTOR_TOP_K,
    dto_hybrid::{
        ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem,
        MAX_PAYLOAD_LIST_LEN, MAX_PAYLOAD_PREDICATE_DEPTH, MAX_PAYLOAD_STR_BYTES,
        MAX_TEXT_QUERY_BYTES, MultiVectorQueryReq, MultiVectorQueryResp, PayloadPredicate,
        PayloadValue, QueryPlanInfo, ScoredTableItem,
    },
    item::{MAX_MULTI_VECTOR_DIM, MAX_MULTI_VECTOR_TOKENS, MAX_SPARSE_TERMS},
    schema::{MAX_VECTOR_DIMENSION, TableId},
};
use model::Error;
use model::Result;

impl Writer<'_> {
    fn write_payload_value(&mut self, v: &PayloadValue) -> Result<()> {
        match v {
            PayloadValue::Keyword(s) => {
                self.u8(0);
                self.str(s)?;
            }
            PayloadValue::Int(i) => {
                self.u8(1);
                self.i64(*i);
            }
            PayloadValue::Float(f) => {
                self.u8(2);
                self.f64(*f)?;
            }
            PayloadValue::Bool(b) => {
                self.u8(3);
                self.bool(*b);
            }
            PayloadValue::TagSet(tags) => {
                self.u8(4);
                self.vec(tags, |w, t| w.str(t))?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_payload_predicate(&mut self, pred: &PayloadPredicate) -> Result<()> {
        match pred {
            PayloadPredicate::Eq { attribute, value } => {
                self.u8(0);
                self.str(attribute)?;
                self.write_payload_value(value)?;
            }
            PayloadPredicate::In { attribute, values } => {
                self.u8(1);
                self.str(attribute)?;
                self.vec(values, Self::write_payload_value)?;
            }
            PayloadPredicate::Range {
                attribute,
                min,
                max,
            } => {
                self.u8(2);
                self.str(attribute)?;
                self.opt(min.as_ref(), |w, &v| w.f64(v))?;
                self.opt(max.as_ref(), |w, &v| w.f64(v))?;
            }
            PayloadPredicate::BoolEq { attribute, value } => {
                self.u8(3);
                self.str(attribute)?;
                self.bool(*value);
            }
            PayloadPredicate::TagContainsAny { attribute, tags } => {
                self.u8(4);
                self.str(attribute)?;
                self.vec(tags, |w, t| w.str(t))?;
            }
            PayloadPredicate::And(preds) => {
                self.u8(5);
                self.vec(preds, Self::write_payload_predicate)?;
            }
            PayloadPredicate::Or(preds) => {
                self.u8(6);
                self.vec(preds, Self::write_payload_predicate)?;
            }
            PayloadPredicate::RangeBounds {
                attribute,
                min,
                min_inclusive,
                max,
                max_inclusive,
            } => {
                self.u8(7);
                self.str(attribute)?;
                self.opt(min.as_ref(), |w, &v| w.f64(v))?;
                self.bool(*min_inclusive);
                self.opt(max.as_ref(), |w, &v| w.f64(v))?;
                self.bool(*max_inclusive);
            }
            PayloadPredicate::TagContainsAll { attribute, tags } => {
                self.u8(8);
                self.str(attribute)?;
                self.vec(tags, |w, t| w.str(t))?;
            }
        }
        Ok(())
    }

    fn write_fusion(&mut self, fusion: FusionStrategy) -> Result<()> {
        match fusion {
            FusionStrategy::Rrf { k } => {
                self.u8(0);
                self.u32(k);
            }
            FusionStrategy::WeightedLinear {
                dense_weight,
                sparse_weight,
            } => {
                self.u8(1);
                self.f32(dense_weight)?;
                self.f32(sparse_weight)?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_hybrid_query_req(&mut self, r: &HybridQueryReq) -> Result<()> {
        r.validate()?;
        self.u64(r.table_id.0);
        self.opt(r.dense_index.as_deref(), |w, s| w.str(s))?;
        self.opt(r.dense_vector.as_deref(), |w, v| w.vec(v, |w, &f| w.f32(f)))?;
        self.opt(r.sparse_index.as_deref(), |w, s| w.str(s))?;
        self.opt(r.sparse_vector.as_deref(), |w, sv| {
            w.vec(sv, |w, &(id, weight)| {
                w.u32(id);
                w.f32(weight)
            })
        })?;
        self.opt(r.text_query.as_deref(), |w, s| w.str(s))?;
        self.write_fusion(r.fusion)?;
        self.opt(r.payload_filter.as_ref(), Self::write_payload_predicate)?;
        self.u32(r.top_k as u32);
        self.opt(r.nprobe.as_ref(), |w, &n| {
            w.u32(n as u32);
            Ok(())
        })?;
        self.opt(r.ef_search.as_ref(), |w, &e| {
            w.u32(e as u32);
            Ok(())
        })?;
        self.bool(r.consistent_read);
        self.bool(r.include_item);
        self.bool(r.explain);
        Ok(())
    }

    pub(crate) fn write_multi_vector_query_req(&mut self, r: &MultiVectorQueryReq) -> Result<()> {
        r.validate()?;
        self.u64(r.table_id.0);
        self.str(&r.index_name)?;
        self.vec(&r.query_vectors, |w, tok| w.vec(tok, |w, &f| w.f32(f)))?;
        self.opt(r.payload_filter.as_ref(), Self::write_payload_predicate)?;
        self.u32(r.top_k as u32);
        self.bool(r.consistent_read);
        self.bool(r.include_item);
        self.bool(r.explain);
        Ok(())
    }

    fn write_query_plan(&mut self, plan: &QueryPlanInfo) -> Result<()> {
        plan.validate()?;
        self.u8(match plan.execution_path {
            ExecutionPath::DenseOnly => 0,
            ExecutionPath::SparseWand => 1,
            ExecutionPath::HybridRrf => 2,
            ExecutionPath::HybridLinear => 3,
            ExecutionPath::PayloadPreFilterExact => 4,
            ExecutionPath::PostFilterIvfBitmap => 5,
            ExecutionPath::MultiVectorMaxSim => 6,
        });
        self.u64(plan.estimated_candidates);
        self.u16(plan.selectivity_bps);
        Ok(())
    }

    pub(crate) fn write_hybrid_query_resp(&mut self, r: &HybridQueryResp) -> Result<()> {
        self.vec(&r.items, |w, item| {
            w.write_key(&item.key)?;
            w.opt(item.item.as_ref(), Self::write_item)?;
            w.f32(item.score)?;
            w.opt(item.dense_rank.as_ref(), |w, &rk| {
                w.u32(rk);
                Ok(())
            })?;
            w.opt(item.sparse_rank.as_ref(), |w, &rk| {
                w.u32(rk);
                Ok(())
            })
        })?;
        self.opt(r.plan.as_ref(), Self::write_query_plan)
    }

    pub(crate) fn write_multi_vector_query_resp(&mut self, r: &MultiVectorQueryResp) -> Result<()> {
        self.vec(&r.items, |w, hit| {
            w.write_key(&hit.key)?;
            w.opt(hit.item.as_ref(), Self::write_item)?;
            w.f32(hit.score)
        })?;
        self.opt(r.plan.as_ref(), Self::write_query_plan)
    }
}

impl<'a> Reader<'a> {
    fn read_payload_value(&mut self) -> Result<PayloadValue> {
        let v = match self.u8()? {
            0 => PayloadValue::Keyword(self.str(MAX_PAYLOAD_STR_BYTES)?),
            1 => PayloadValue::Int(self.i64()?),
            2 => PayloadValue::Float(self.f64()?),
            3 => PayloadValue::Bool(self.bool()?),
            4 => PayloadValue::TagSet(
                self.vec(MAX_PAYLOAD_LIST_LEN, |r| r.str(MAX_PAYLOAD_STR_BYTES))?,
            ),
            _ => return Err(Error::corruption("unknown payload value tag")),
        };
        v.validate()?;
        Ok(v)
    }

    pub(crate) fn read_payload_predicate(&mut self, depth: usize) -> Result<PayloadPredicate> {
        if depth >= MAX_PAYLOAD_PREDICATE_DEPTH {
            return Err(Error::corruption("payload predicate depth exceeds 16"));
        }
        let pred = match self.u8()? {
            0 => PayloadPredicate::Eq {
                attribute: self.str(255)?,
                value: self.read_payload_value()?,
            },
            1 => PayloadPredicate::In {
                attribute: self.str(255)?,
                values: self.vec(MAX_PAYLOAD_LIST_LEN, Self::read_payload_value)?,
            },
            2 => PayloadPredicate::Range {
                attribute: self.str(255)?,
                min: self.opt(Self::f64)?,
                max: self.opt(Self::f64)?,
            },
            3 => PayloadPredicate::BoolEq {
                attribute: self.str(255)?,
                value: self.bool()?,
            },
            4 => PayloadPredicate::TagContainsAny {
                attribute: self.str(255)?,
                tags: self.vec(MAX_PAYLOAD_LIST_LEN, |r| r.str(MAX_PAYLOAD_STR_BYTES))?,
            },
            5 => PayloadPredicate::And(self.vec(MAX_PAYLOAD_LIST_LEN, |r| {
                r.read_payload_predicate(depth + 1)
            })?),
            6 => PayloadPredicate::Or(self.vec(MAX_PAYLOAD_LIST_LEN, |r| {
                r.read_payload_predicate(depth + 1)
            })?),
            7 => PayloadPredicate::RangeBounds {
                attribute: self.str(255)?,
                min: self.opt(Self::f64)?,
                min_inclusive: self.bool()?,
                max: self.opt(Self::f64)?,
                max_inclusive: self.bool()?,
            },
            8 => PayloadPredicate::TagContainsAll {
                attribute: self.str(255)?,
                tags: self.vec(MAX_PAYLOAD_LIST_LEN, |r| r.str(MAX_PAYLOAD_STR_BYTES))?,
            },
            _ => return Err(Error::corruption("unknown payload predicate tag")),
        };
        pred.validate()?;
        Ok(pred)
    }

    fn read_fusion(&mut self) -> Result<FusionStrategy> {
        let fusion = match self.u8()? {
            0 => FusionStrategy::Rrf { k: self.u32()? },
            1 => FusionStrategy::WeightedLinear {
                dense_weight: self.f32()?,
                sparse_weight: self.f32()?,
            },
            _ => return Err(Error::corruption("unknown fusion strategy tag")),
        };
        fusion.validate()?;
        Ok(fusion)
    }

    pub(crate) fn read_hybrid_query_req(&mut self) -> Result<HybridQueryReq> {
        let r = HybridQueryReq {
            table_id: TableId(self.u64()?),
            dense_index: self.opt(|r| r.str(255))?,
            dense_vector: self.opt(|r| r.vec(MAX_VECTOR_DIMENSION as usize, Self::f32))?,
            sparse_index: self.opt(|r| r.str(255))?,
            sparse_vector: self.opt(|r| r.vec(MAX_SPARSE_TERMS, |r| Ok((r.u32()?, r.f32()?))))?,
            text_query: self.opt(|r| r.str(MAX_TEXT_QUERY_BYTES))?,
            fusion: self.read_fusion()?,
            payload_filter: self.opt(|r| r.read_payload_predicate(0))?,
            top_k: self.u32()? as usize,
            nprobe: self.opt(|r| Ok(r.u32()? as usize))?,
            ef_search: self.opt(|r| Ok(r.u32()? as usize))?,
            consistent_read: self.bool()?,
            include_item: self.bool()?,
            explain: self.bool()?,
        };
        r.validate()?;
        Ok(r)
    }

    pub(crate) fn read_multi_vector_query_req(&mut self) -> Result<MultiVectorQueryReq> {
        let r = MultiVectorQueryReq {
            table_id: TableId(self.u64()?),
            index_name: self.str(255)?,
            query_vectors: self.vec(MAX_MULTI_VECTOR_TOKENS, |r| {
                r.vec(MAX_MULTI_VECTOR_DIM, Self::f32)
            })?,
            payload_filter: self.opt(|r| r.read_payload_predicate(0))?,
            top_k: self.u32()? as usize,
            consistent_read: self.bool()?,
            include_item: self.bool()?,
            explain: self.bool()?,
        };
        r.validate()?;
        Ok(r)
    }

    fn read_query_plan(&mut self) -> Result<QueryPlanInfo> {
        let execution_path = match self.u8()? {
            0 => ExecutionPath::DenseOnly,
            1 => ExecutionPath::SparseWand,
            2 => ExecutionPath::HybridRrf,
            3 => ExecutionPath::HybridLinear,
            4 => ExecutionPath::PayloadPreFilterExact,
            5 => ExecutionPath::PostFilterIvfBitmap,
            6 => ExecutionPath::MultiVectorMaxSim,
            _ => return Err(Error::corruption("unknown query execution path tag")),
        };
        let plan = QueryPlanInfo {
            execution_path,
            estimated_candidates: self.u64()?,
            selectivity_bps: self.u16()?,
        };
        plan.validate()?;
        Ok(plan)
    }

    pub(crate) fn read_hybrid_query_resp(&mut self) -> Result<HybridQueryResp> {
        Ok(HybridQueryResp {
            items: self.vec(MAX_VECTOR_TOP_K, |r| {
                Ok(HybridScoredItem {
                    key: r.read_key()?,
                    item: r.opt(Self::read_item)?,
                    score: r.f32()?,
                    dense_rank: r.opt(Self::u32)?,
                    sparse_rank: r.opt(Self::u32)?,
                })
            })?,
            plan: self.opt(Self::read_query_plan)?,
        })
    }

    pub(crate) fn read_multi_vector_query_resp(&mut self) -> Result<MultiVectorQueryResp> {
        Ok(MultiVectorQueryResp {
            items: self.vec(MAX_VECTOR_TOP_K, |r| {
                Ok(ScoredTableItem {
                    key: r.read_key()?,
                    item: r.opt(Self::read_item)?,
                    score: r.f32()?,
                })
            })?,
            plan: self.opt(Self::read_query_plan)?,
        })
    }
}
