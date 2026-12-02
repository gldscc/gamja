//! Console API execution & scatter-gather merge for Hybrid and Multi-Vector table search.

mod builder;

pub use builder::{HybridSearchReq, HybridSearchResp, MultiVecSearchReq, MultiVecSearchResp};
#[cfg(test)]
pub use builder::{parse_fusion_value, parse_payload_predicate};

use builder::{build_hybrid_query_req, build_multivec_query_req};
use contracts::table::{
    HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp,
    PartitionDirectorySnapshot, VectorSearchPort,
    merge::{merge_hybrid_responses, merge_multivec_responses},
};
use model::Result;
use transport::{AgentPool, ControllerClient, TableClient};

pub fn execute_hybrid_search(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    input: HybridSearchReq,
) -> Result<HybridSearchResp> {
    let (schema, dir) = crate::user_tables_ops::resolve_table(pool, controller, table_name)?;
    let req = build_hybrid_query_req(schema.id, input)?;
    req.validate()?;
    let resp = dispatch_hybrid(pool, dir.as_ref(), &req)?;
    Ok(HybridSearchResp {
        table: schema.name,
        table_id: schema.id.get(),
        result: resp,
    })
}

pub fn execute_multivec_search(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    input: MultiVecSearchReq,
) -> Result<MultiVecSearchResp> {
    let (schema, dir) = crate::user_tables_ops::resolve_table(pool, controller, table_name)?;
    let req = build_multivec_query_req(schema.id, input)?;
    req.validate()?;
    let resp = dispatch_multivec(pool, dir.as_ref(), &req)?;
    Ok(MultiVecSearchResp {
        table: schema.name,
        table_id: schema.id.get(),
        result: resp,
    })
}

fn scatter_query<Resp>(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    mut call: impl FnMut(TableClient) -> Result<Resp>,
    merge: impl FnOnce(Vec<Resp>) -> Resp,
) -> Result<Resp> {
    let Some(snapshot) = dir.filter(|d| !d.partitions.is_empty()) else {
        return call(pool.table_client()?);
    };
    if snapshot.partitions.len() == 1 {
        let client = pool
            .table_client_for_group(snapshot.partitions[0].group_id)
            .or_else(|_| pool.table_client())?;
        return call(client);
    }
    let mut responses = Vec::with_capacity(snapshot.partitions.len());
    for part in &snapshot.partitions {
        let client = pool
            .table_client_for_group(part.group_id)
            .or_else(|_| pool.table_client())?;
        responses.push(call(client)?);
    }
    Ok(merge(responses))
}

fn dispatch_hybrid(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    req: &HybridQueryReq,
) -> Result<HybridQueryResp> {
    scatter_query(
        pool,
        dir,
        |client| client.hybrid_query(req),
        |responses| merge_hybrid_responses(responses, req.fusion, req.top_k),
    )
}

fn dispatch_multivec(
    pool: &AgentPool,
    dir: Option<&PartitionDirectorySnapshot>,
    req: &MultiVectorQueryReq,
) -> Result<MultiVectorQueryResp> {
    scatter_query(
        pool,
        dir,
        |client| client.multi_vector_query(req),
        |responses| merge_multivec_responses(responses, req.top_k),
    )
}
