//! Argument parsers for `gamja table vector {create,hybrid,multivec}`.

use super::vector_specs::{
    next_arg, parse_dense_spec, parse_key_attr, parse_multivec_spec, parse_payload_spec,
    parse_sparse_spec,
};
use crate::{number, text};
use contracts::table::{
    AttributeType, FusionStrategy, HybridQueryReq, KeyAttribute, KeySchema, MultiVectorQueryReq,
    PayloadPredicate, ProvisionedThroughput, TableId, TableName, TableSchema,
};
use model::{Error, Result};
use std::{
    ffi::OsString,
    time::{SystemTime, UNIX_EPOCH},
};
use transport::CreateTableRequest;

pub(super) fn build_create_table_request(
    table: &str,
    args: &[OsString],
) -> Result<(CreateTableRequest, bool)> {
    TableName::validate_str(table)?;
    let mut table_id = TableId(1);
    let mut pk = KeyAttribute {
        name: "pk".to_owned(),
        kind: AttributeType::String,
    };
    let mut sk: Option<KeyAttribute> = None;
    let mut initial_partitions: usize = 1;
    let mut vector_indexes = Vec::new();
    let mut sparse_indexes = Vec::new();
    let mut payload_indexes = Vec::new();
    let mut multi_vector_indexes = Vec::new();
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--table-id" => {
                table_id = TableId(number(next_arg(args, i, "--table-id")?)?);
                i += 2;
            }
            "--pk" => {
                pk = parse_key_attr(text(next_arg(args, i, "--pk")?)?)?;
                i += 2;
            }
            "--sk" => {
                sk = Some(parse_key_attr(text(next_arg(args, i, "--sk")?)?)?);
                i += 2;
            }
            "--partitions" => {
                initial_partitions = number(next_arg(args, i, "--partitions")?)?;
                i += 2;
            }
            "--dense" => {
                vector_indexes.push(parse_dense_spec(text(next_arg(args, i, "--dense")?)?)?);
                i += 2;
            }
            "--sparse" => {
                sparse_indexes.push(parse_sparse_spec(text(next_arg(args, i, "--sparse")?)?)?);
                i += 2;
            }
            "--payload" => {
                payload_indexes.push(parse_payload_spec(text(next_arg(args, i, "--payload")?)?)?);
                i += 2;
            }
            "--multivec" => {
                multi_vector_indexes.push(parse_multivec_spec(text(next_arg(
                    args,
                    i,
                    "--multivec",
                )?)?)?);
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown vector create flag (see `gamja table vector --help`)",
                ));
            }
        }
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_millis() as u64);
    let schema = TableSchema {
        id: table_id,
        name: table.to_owned(),
        key_schema: KeySchema {
            partition_key: pk,
            sort_key: sk,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes,
        sparse_indexes,
        payload_indexes,
        multi_vector_indexes,
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: now_ms,
    };
    let req = CreateTableRequest {
        schema,
        initial_partitions,
    };
    req.validate()?;
    Ok((req, dry_run))
}

pub(super) fn build_hybrid_query_req(
    table_id: TableId,
    args: &[OsString],
) -> Result<HybridQueryReq> {
    let mut dense_index: Option<String> = None;
    let mut dense_vector: Option<Vec<f32>> = None;
    let mut sparse_index: Option<String> = None;
    let mut sparse_vector: Option<Vec<(u32, f32)>> = None;
    let mut text_query: Option<String> = None;
    let mut fusion_kind = "rrf".to_owned();
    let mut rrf_k: u32 = 60;
    let mut dense_weight: f32 = 0.7;
    let mut sparse_weight: f32 = 0.3;
    let mut payload_filter: Option<PayloadPredicate> = None;
    let mut top_k: usize = 10;
    let mut nprobe: Option<usize> = None;
    let mut ef_search: Option<usize> = None;
    let mut consistent_read = false;
    let mut include_item = true;
    let mut explain = false;

    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--dense-index" => {
                dense_index = Some(text(next_arg(args, i, "--dense-index")?)?.to_owned());
                i += 2;
            }
            "--dense-vector" => {
                dense_vector = Some(parse_f32_vec(text(next_arg(args, i, "--dense-vector")?)?)?);
                i += 2;
            }
            "--sparse-index" => {
                sparse_index = Some(text(next_arg(args, i, "--sparse-index")?)?.to_owned());
                i += 2;
            }
            "--sparse-vector" => {
                sparse_vector = Some(parse_sparse_vec(text(next_arg(
                    args,
                    i,
                    "--sparse-vector",
                )?)?)?);
                i += 2;
            }
            "--text" | "--text-query" => {
                text_query = Some(text(next_arg(args, i, "--text")?)?.to_owned());
                i += 2;
            }
            "--fusion" => {
                fusion_kind = text(next_arg(args, i, "--fusion")?)?.to_ascii_lowercase();
                i += 2;
            }
            "--rrf-k" => {
                rrf_k = number(next_arg(args, i, "--rrf-k")?)?;
                i += 2;
            }
            "--dense-weight" => {
                dense_weight = number(next_arg(args, i, "--dense-weight")?)?;
                i += 2;
            }
            "--sparse-weight" => {
                sparse_weight = number(next_arg(args, i, "--sparse-weight")?)?;
                i += 2;
            }
            "--filter" => {
                payload_filter = Some(parse_filter_json(text(next_arg(args, i, "--filter")?)?)?);
                i += 2;
            }
            "--top-k" => {
                top_k = number(next_arg(args, i, "--top-k")?)?;
                i += 2;
            }
            "--nprobe" => {
                nprobe = Some(number(next_arg(args, i, "--nprobe")?)?);
                i += 2;
            }
            "--ef-search" => {
                ef_search = Some(number(next_arg(args, i, "--ef-search")?)?);
                i += 2;
            }
            "--consistent-read" => {
                consistent_read = true;
                i += 1;
            }
            "--no-item" => {
                include_item = false;
                i += 1;
            }
            "--explain" => {
                explain = true;
                i += 1;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown hybrid query flag (expected --dense-index, --sparse-index, --text, --filter, --top-k, --explain)",
                ));
            }
        }
    }

    let fusion = match fusion_kind.as_str() {
        "rrf" => FusionStrategy::Rrf { k: rrf_k },
        "linear" | "weighted_linear" => FusionStrategy::WeightedLinear {
            dense_weight,
            sparse_weight,
        },
        _ => {
            return Err(Error::InvalidArgument(
                "invalid --fusion strategy (expected rrf or linear)",
            ));
        }
    };

    let req = HybridQueryReq {
        table_id,
        dense_index,
        dense_vector,
        sparse_index,
        sparse_vector,
        text_query,
        fusion,
        payload_filter,
        top_k,
        nprobe,
        ef_search,
        consistent_read,
        include_item,
        explain,
    };
    req.validate()?;
    Ok(req)
}

pub(super) fn build_multivec_query_req(
    table_id: TableId,
    args: &[OsString],
) -> Result<MultiVectorQueryReq> {
    let mut index_name: Option<String> = None;
    let mut query_vectors: Option<Vec<Vec<f32>>> = None;
    let mut payload_filter: Option<PayloadPredicate> = None;
    let mut top_k: usize = 10;
    let mut consistent_read = false;
    let mut include_item = true;
    let mut explain = false;

    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--index" => {
                index_name = Some(text(next_arg(args, i, "--index")?)?.to_owned());
                i += 2;
            }
            "--vectors" => {
                query_vectors = Some(parse_multivec_matrix(text(next_arg(
                    args,
                    i,
                    "--vectors",
                )?)?)?);
                i += 2;
            }
            "--filter" => {
                payload_filter = Some(parse_filter_json(text(next_arg(args, i, "--filter")?)?)?);
                i += 2;
            }
            "--top-k" => {
                top_k = number(next_arg(args, i, "--top-k")?)?;
                i += 2;
            }
            "--consistent-read" => {
                consistent_read = true;
                i += 1;
            }
            "--no-item" => {
                include_item = false;
                i += 1;
            }
            "--explain" => {
                explain = true;
                i += 1;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown multivec query flag (expected --index, --vectors, --filter, --top-k, --explain)",
                ));
            }
        }
    }

    let req = MultiVectorQueryReq {
        table_id,
        index_name: index_name.ok_or(Error::InvalidArgument(
            "multivec query requires --index <name>",
        ))?,
        query_vectors: query_vectors.ok_or(Error::InvalidArgument(
            "multivec query requires --vectors <json|v1;v2>",
        ))?,
        payload_filter,
        top_k,
        consistent_read,
        include_item,
        explain,
    };
    req.validate()?;
    Ok(req)
}

fn parse_f32_vec(raw: &str) -> Result<Vec<f32>> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|_| Error::InvalidArgument("invalid JSON dense vector"));
    }
    trimmed
        .split(',')
        .map(|s| {
            s.trim()
                .parse::<f32>()
                .map_err(|_| Error::InvalidArgument("invalid float in dense vector"))
        })
        .collect()
}

fn parse_sparse_vec(raw: &str) -> Result<Vec<(u32, f32)>> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|_| Error::InvalidArgument("invalid JSON sparse vector"));
    }
    trimmed
        .split(',')
        .map(|pair| {
            let (id, w) = pair.trim().split_once(':').ok_or(Error::InvalidArgument(
                "sparse vector pair must be id:weight",
            ))?;
            let tid = id
                .trim()
                .parse::<u32>()
                .map_err(|_| Error::InvalidArgument("invalid sparse term id"))?;
            let weight = w
                .trim()
                .parse::<f32>()
                .map_err(|_| Error::InvalidArgument("invalid sparse weight"))?;
            Ok((tid, weight))
        })
        .collect()
}

fn parse_multivec_matrix(raw: &str) -> Result<Vec<Vec<f32>>> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|_| Error::InvalidArgument("invalid JSON multi-vector matrix"));
    }
    trimmed.split(';').map(parse_f32_vec).collect()
}

fn parse_filter_json(raw: &str) -> Result<PayloadPredicate> {
    let pred: PayloadPredicate = serde_json::from_str(raw)
        .map_err(|_| Error::InvalidArgument("invalid PayloadPredicate JSON"))?;
    pred.validate()?;
    Ok(pred)
}
