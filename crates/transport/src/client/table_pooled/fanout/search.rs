//! Parallel scatter-gather for `VectorQuery`, `HybridQuery`, and `MultiVectorQuery`
//! across partitions via `model::exec::global_fanout_pool()`.

use super::{collect_fanout_results, dispatch_fanout};
use crate::client::{TableClient, table_pooled::PooledTableClient};
use contracts::table::{
    HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp, TableId, TableKey,
    VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort,
    merge::{merge_hybrid_responses, merge_multivec_responses},
};
use model::Result;
use std::{cmp::Ordering, collections::HashMap, sync::Arc};

fn canonical_key_bytes(key: &TableKey) -> Vec<u8> {
    key.encode_composite_key()
        .unwrap_or_else(|_| format!("{key:?}").into_bytes())
}

fn merge_vector_query_responses(resps: Vec<VectorQueryResp>, top_k: usize) -> VectorQueryResp {
    let mut probed_lists = 0usize;
    let mut dedup: HashMap<Vec<u8>, VectorSearchHit> = HashMap::new();
    for resp in resps {
        probed_lists = probed_lists.saturating_add(resp.probed_lists);
        for hit in resp.hits {
            let key_bytes = canonical_key_bytes(&hit.key);
            if let Some(existing) = dedup.get_mut(&key_bytes) {
                if hit.score.total_cmp(&existing.score) == Ordering::Greater {
                    existing.score = hit.score;
                    if hit.item.is_some() {
                        existing.item = hit.item;
                    }
                } else if existing.item.is_none() && hit.item.is_some() {
                    existing.item = hit.item;
                }
            } else {
                dedup.insert(key_bytes, hit);
            }
        }
    }
    let mut entries: Vec<(VectorSearchHit, Vec<u8>)> =
        dedup.into_iter().map(|(k, h)| (h, k)).collect();
    entries.sort_by(|(a, ak), (b, bk)| b.score.total_cmp(&a.score).then_with(|| ak.cmp(bk)));
    entries.truncate(top_k);
    VectorQueryResp {
        hits: entries.into_iter().map(|(h, _)| h).collect(),
        probed_lists,
    }
}

impl PooledTableClient {
    fn scatter_gather_search<Req, Resp, F, M>(
        &self,
        table_id: TableId,
        req: &Req,
        rpc: F,
        merge: M,
    ) -> Result<Resp>
    where
        Req: Clone + Send + Sync + 'static,
        Resp: Send + 'static,
        F: Fn(&TableClient, &Req) -> Result<Resp> + Copy + Send + Sync + 'static,
        M: Fn(Vec<Resp>) -> Resp,
    {
        self.execute_with_dir_retry(
            table_id,
            |dir| {
                if dir.partitions.len() <= 1 {
                    let client = self.single_partition_client(dir)?;
                    return rpc(&client, req);
                }
                let mut jobs = Vec::with_capacity(dir.partitions.len());
                for part in &dir.partitions {
                    jobs.push(self.client_for_range(part)?);
                }
                let req_arc = Arc::new(req.clone());
                let results = dispatch_fanout(jobs, move |client| rpc(&client, &req_arc))?;
                let resps = collect_fanout_results(results)?;
                Ok(merge(resps))
            },
            || self.execute_primary_with_retry(table_id, |c| rpc(c, req)),
        )
    }

    pub(in crate::client::table_pooled) fn execute_vector_query_fanout(
        &self,
        req: &VectorQueryReq,
    ) -> Result<VectorQueryResp> {
        self.scatter_gather_search(
            req.table_id,
            req,
            |client, r| client.vector_query(r),
            |resps| merge_vector_query_responses(resps, req.top_k),
        )
    }

    pub(in crate::client::table_pooled) fn execute_hybrid_query(
        &self,
        req: &HybridQueryReq,
    ) -> Result<HybridQueryResp> {
        self.scatter_gather_search(
            req.table_id,
            req,
            |client, r| client.hybrid_query(r),
            |resps| merge_hybrid_responses(resps, req.fusion, req.top_k),
        )
    }

    pub(in crate::client::table_pooled) fn execute_multi_vector_query(
        &self,
        req: &MultiVectorQueryReq,
    ) -> Result<MultiVectorQueryResp> {
        self.scatter_gather_search(
            req.table_id,
            req,
            |client, r| client.multi_vector_query(r),
            |resps| merge_multivec_responses(resps, req.top_k),
        )
    }
}
