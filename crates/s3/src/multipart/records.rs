use std::collections::BTreeMap;

use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
    MAX_QUERY_LIMIT, PlatformTableClient, QueryReq, ReturnValues, TableId, TableKey,
    TransactWriteAction, TransactWriteReq,
    platform_specs::{s3_buckets_spec, s3_parts_spec, s3_uploads_spec},
};
use model::ChunkId;
use s3s::S3Result;
use serde::{Serialize, de::DeserializeOwned};

use super::*;

pub(crate) const BUCKET_QUOTA: &str = "__quota__";
pub(crate) const QUOTA_COUNTERS_KEY: &str = "counters";
pub(crate) const BUCKET_INTENT: &str = "__intent__";
pub(crate) const BUCKET_GC: &str = "__gc__";
pub(crate) const BUCKET_WEB: &str = "__web__";
pub(crate) const BUCKET_TTL: &str = "__ttl__";
const MAX_RECORD_BYTES: usize = 60 * 1024;

#[derive(Clone)]
pub(crate) struct S3Tables {
    pub(crate) client: PlatformTableClient,
    pub(crate) buckets: TableId,
    pub(crate) uploads: TableId,
    pub(crate) parts: TableId,
}

impl S3Tables {
    pub(crate) fn ensure(client: &PlatformTableClient) -> model::Result<Self> {
        let ids = client.ensure_tables(&[s3_buckets_spec(), s3_uploads_spec(), s3_parts_spec()])?;
        if ids.len() != 3 {
            return Err(model::Error::backend_message(
                "incomplete S3 platform tables bootstrap",
            ));
        }
        Ok(Self {
            client: client.clone(),
            buckets: ids[0],
            uploads: ids[1],
            parts: ids[2],
        })
    }
}

pub(crate) fn initialize(persistent: &crate::PersistentState) -> model::Result<(S3Tables, u64)> {
    let tables = S3Tables::ensure(&persistent.tables)?;
    let (_, bytes) = read_quota(&tables)?;
    Ok((tables, bytes))
}

pub(super) fn read_quota(tables: &S3Tables) -> model::Result<(u64, u64)> {
    let resp = tables.client.tables().get_item(&GetItemReq {
        table_id: tables.buckets,
        key: bucket_key(BUCKET_QUOTA, QUOTA_COUNTERS_KEY),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    let Some(item) = resp.item else {
        return Ok((0, 0));
    };
    let read_u64 = |attr: &str| -> model::Result<u64> {
        match item.get(attr) {
            None => Ok(0),
            Some(AttributeValue::N(raw)) => raw
                .parse::<u64>()
                .map_err(|_| model::Error::Corruption(format!("invalid S3 quota {attr}").into())),
            Some(_) => Err(model::Error::Corruption(
                format!("corrupt S3 quota {attr}").into(),
            )),
        }
    };
    Ok((read_u64("slots")?, read_u64("bytes")?))
}

pub(super) fn encode(value: &impl Serialize) -> S3Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(crate::server::internal)?;
    if bytes.len() > 48 * 1024 {
        return Err(s3s::s3_error!(
            InvalidRequest,
            "Native multipart record exceeds bound"
        ));
    }
    Ok(bytes)
}

pub(super) fn bucket_key(bucket: &str, record_key: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(bucket.to_owned()),
        sk: Some(KeyScalar::String(record_key.to_owned())),
    }
}

pub(super) fn upload_table_key(id: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(id.to_owned()),
        sk: None,
    }
}

pub(super) fn part_table_key(id: &str, number: i32) -> TableKey {
    TableKey {
        pk: KeyScalar::String(id.to_owned()),
        sk: Some(KeyScalar::Number(number.to_string())),
    }
}

pub(super) fn intent_sk(upload_id: &str, intent_id: &str) -> String {
    format!("{upload_id}/{intent_id}")
}

pub(super) fn rev_cond(rev: ChunkId) -> ConditionExpr {
    ConditionExpr {
        expression: "rev = :rev".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":rev".to_owned(), AttributeValue::B(rev.0.to_vec()))]),
    }
}

pub(super) fn missing_cond(attr: &str) -> ConditionExpr {
    ConditionExpr {
        expression: format!("attribute_not_exists({attr})"),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(super) fn upload_ttl_secs(upload: &Upload, state: &crate::server::State) -> u64 {
    upload
        .session
        .touched
        .saturating_add(state.config.multipart.multipart_ttl.as_secs())
}

pub(super) fn build_upload_item(upload: &Upload, ttl_secs: u64) -> S3Result<(Item, ChunkId)> {
    let bytes = encode(upload)?;
    let rev = ChunkId::from_bytes(&bytes);
    let mut item = BTreeMap::from([
        ("upload_id".to_owned(), AttributeValue::S(upload.id.clone())),
        ("val".to_owned(), AttributeValue::B(bytes)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        (
            "ttl_secs".to_owned(),
            AttributeValue::N(ttl_secs.to_string()),
        ),
    ]);
    if matches!(upload.phase, Phase::Open | Phase::Completing { .. }) {
        item.insert(
            "dataset_key".to_owned(),
            AttributeValue::S(dataset_key_val(upload.dataset)),
        );
        item.insert(
            "object_sort".to_owned(),
            AttributeValue::S(object_sort_key(upload)),
        );
    }
    Ok((item, rev))
}

pub(super) fn build_part_item(
    upload_id: &str,
    record: &PartRecord,
    ttl_secs: u64,
) -> S3Result<(Item, ChunkId)> {
    let bytes = encode(record)?;
    let rev = ChunkId::from_bytes(&bytes);
    let item = BTreeMap::from([
        (
            "upload_id".to_owned(),
            AttributeValue::S(upload_id.to_owned()),
        ),
        (
            "part_number".to_owned(),
            AttributeValue::N(record.part.number.to_string()),
        ),
        ("val".to_owned(), AttributeValue::B(bytes)),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
        (
            "ttl_secs".to_owned(),
            AttributeValue::N(ttl_secs.to_string()),
        ),
    ]);
    Ok((item, rev))
}

pub(super) fn build_bucket_item(
    bucket: &str,
    record_key: &str,
    bytes: &[u8],
) -> S3Result<(Item, ChunkId)> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(s3s::s3_error!(
            InvalidRequest,
            "Native multipart record exceeds bound"
        ));
    }
    let rev = ChunkId::from_bytes(bytes);
    let item = BTreeMap::from([
        ("bucket".to_owned(), AttributeValue::S(bucket.to_owned())),
        (
            "record_key".to_owned(),
            AttributeValue::S(record_key.to_owned()),
        ),
        ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ]);
    Ok((item, rev))
}

pub(super) fn decode_item<T: DeserializeOwned>(item: &Item) -> S3Result<Loaded<T>> {
    let bytes = match item.get("val") {
        Some(AttributeValue::B(b)) => b,
        _ => {
            return Err(s3s::s3_error!(
                InternalError,
                "Missing native multipart record value"
            ));
        }
    };
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(s3s::s3_error!(
            InternalError,
            "Oversized native multipart record"
        ));
    }
    let rev = match item.get("rev") {
        Some(AttributeValue::B(b)) if b.len() == 32 => {
            let mut raw = [0u8; 32];
            raw.copy_from_slice(b);
            ChunkId(raw)
        }
        _ => ChunkId::from_bytes(bytes),
    };
    let value = serde_json::from_slice(bytes).map_err(crate::server::internal)?;
    Ok(Loaded { value, rev })
}

pub(super) fn load_upload_raw(
    state: &crate::server::State,
    id: &str,
) -> S3Result<Option<Loaded<Upload>>> {
    let resp = state
        .s3_tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: state.s3_tables.uploads,
            key: upload_table_key(id),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(error)?;
    resp.item.as_ref().map(decode_item::<Upload>).transpose()
}

pub(super) fn load_intent(
    state: &crate::server::State,
    record_key: &str,
) -> S3Result<Option<Loaded<Intent>>> {
    let resp = state
        .s3_tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: state.s3_tables.buckets,
            key: bucket_key(BUCKET_INTENT, record_key),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(error)?;
    resp.item.as_ref().map(decode_item::<Intent>).transpose()
}

pub(super) fn query_bucket_keys(
    state: &crate::server::State,
    bucket: &str,
    sk_prefix: Option<&str>,
    after: Option<&str>,
    limit: usize,
) -> S3Result<(Vec<String>, Option<String>)> {
    let mut vals = BTreeMap::from([(":b".to_owned(), AttributeValue::S(bucket.to_owned()))]);
    let expr = if let Some(a) = after {
        vals.insert(":a".to_owned(), AttributeValue::S(a.to_owned()));
        "bucket = :b AND record_key > :a".to_owned()
    } else if let Some(p) = sk_prefix {
        vals.insert(":p".to_owned(), AttributeValue::S(p.to_owned()));
        "bucket = :b AND begins_with(record_key, :p)".to_owned()
    } else {
        "bucket = :b".to_owned()
    };
    let req_limit = limit.clamp(1, MAX_QUERY_LIMIT);
    let resp = state
        .s3_tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: state.s3_tables.buckets,
            index_name: None,
            key_condition: KeyCondition {
                expression: expr,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            scan_index_forward: true,
            consistent_read: true,
            limit: req_limit,
            exclusive_start_key: None,
        })
        .map_err(error)?;
    let mut keys = Vec::with_capacity(resp.items.len());
    for item in resp.items {
        let Some(AttributeValue::S(rk)) = item.get("record_key") else {
            return Err(s3s::s3_error!(InternalError));
        };
        if let Some(p) = sk_prefix
            && !rk.starts_with(p)
        {
            break;
        }
        keys.push(rk.clone());
    }
    let next_cursor = (resp.last_evaluated_key.is_some() && keys.len() == req_limit)
        .then(|| keys.last().cloned())
        .flatten();
    Ok((keys, next_cursor))
}

pub(super) fn delete_bucket_item(
    state: &crate::server::State,
    bucket: &str,
    record_key: &str,
) -> S3Result<()> {
    state
        .s3_tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: state.s3_tables.buckets,
            key: bucket_key(bucket, record_key),
            condition: None,
            return_values: ReturnValues::None,
        })
        .map_err(error)?;
    Ok(())
}

pub(super) fn transact(
    state: &crate::server::State,
    items: Vec<TransactWriteAction>,
) -> model::Result<()> {
    if items.is_empty() {
        return Ok(());
    }
    state
        .s3_tables
        .client
        .tables()
        .transact_write(&TransactWriteReq {
            client_request_token: None,
            items,
        })?;
    Ok(())
}

pub(super) fn error(error: model::Error) -> s3s::S3Error {
    match error {
        model::Error::Conflict(_) => s3s::s3_error!(OperationAborted),
        other => crate::object::storage_error(other),
    }
}

pub(super) fn request_branch_scope() -> S3Result<Option<contracts::branch::BranchSelector>> {
    let Some(sel) = crate::server::current_request_scope::<contracts::branch::BranchSelector>()
    else {
        return Ok(None);
    };
    sel.validate().map_err(error)?;
    if sel.as_of_ms.is_some() {
        return Err(s3s::s3_error!(
            InvalidArgument,
            "cannot mutate historical x-gamja-as-of branch view"
        ));
    }
    if sel.is_main_latest() {
        Ok(None)
    } else {
        Ok(Some((*sel).clone()))
    }
}

pub(super) fn with_upload_branch<R>(
    branch: Option<&contracts::branch::BranchSelector>,
    f: impl FnOnce() -> R,
) -> R {
    let scope =
        branch.map(|branch| std::sync::Arc::new(branch.clone()) as crate::server::RequestScope);
    crate::server::with_request_scope_sync(scope, f)
}

pub(super) fn load_upload(
    state: &crate::server::State,
    id: &str,
    bucket: &str,
    key: &str,
    owner: &str,
) -> S3Result<Loaded<Upload>> {
    crate::server::safe_id(id)?;
    let req_branch = request_branch_scope()?;
    let upload = load_upload_raw(state, id)?.ok_or_else(|| s3s::s3_error!(NoSuchUpload))?;
    if upload.value.id != id
        || upload.value.session.version != 1
        || upload.value.session.bucket != bucket
        || upload.value.session.key != key
        || upload.value.session.owner != owner
        || (req_branch.is_some() && req_branch != upload.value.session.branch)
        || (!(state.internal && upload.value.web.is_some())
            && crate::authentication::resolve_bucket(state, bucket)
                .ok()
                .map(|dataset| dataset.0)
                != Some(upload.value.dataset))
    {
        return Err(s3s::s3_error!(NoSuchUpload));
    }
    Ok(upload)
}

pub(super) fn touch_actions(
    state: &crate::server::State,
    upload: &Upload,
    old_ttl_sk: &str,
    actions: &mut Vec<TransactWriteAction>,
) -> S3Result<()> {
    let ttl = ttl_sk(upload);
    if ttl != old_ttl_sk {
        actions.push(TransactWriteAction::Delete {
            table_id: state.s3_tables.buckets,
            key: bucket_key(BUCKET_TTL, old_ttl_sk),
            condition: None,
        });
        let (item, _) = build_bucket_item(BUCKET_TTL, &ttl, upload.id.as_bytes())?;
        actions.push(TransactWriteAction::Put {
            table_id: state.s3_tables.buckets,
            item,
            condition: None,
        });
    }
    Ok(())
}

pub(super) fn save_upload(
    state: &crate::server::State,
    upload: &mut Loaded<Upload>,
    old_ttl_sk: &str,
    extra: Vec<TransactWriteAction>,
) -> S3Result<()> {
    upload.value.sequence = upload
        .value
        .sequence
        .checked_add(1)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    let ttl = upload_ttl_secs(&upload.value, state);
    let (item, new_rev) = build_upload_item(&upload.value, ttl)?;
    let mut actions = Vec::with_capacity(extra.len() + 3);
    actions.push(TransactWriteAction::Put {
        table_id: state.s3_tables.uploads,
        item,
        condition: Some(rev_cond(upload.rev)),
    });
    touch_actions(state, &upload.value, old_ttl_sk, &mut actions)?;
    actions.extend(extra);
    transact(state, actions).map_err(error)?;
    upload.rev = new_rev;
    Ok(())
}

pub(super) fn load_part_by_number(
    state: &crate::server::State,
    upload_id: &str,
    number: i32,
) -> S3Result<Option<Loaded<PartRecord>>> {
    let resp = state
        .s3_tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: state.s3_tables.parts,
            key: part_table_key(upload_id, number),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .map_err(error)?;
    resp.item
        .as_ref()
        .map(decode_item::<PartRecord>)
        .transpose()
}

pub(super) fn load_part(
    state: &crate::server::State,
    upload: &Upload,
    number: i32,
) -> S3Result<Option<Loaded<PartRecord>>> {
    let Some(part) = load_part_by_number(state, &upload.id, number)? else {
        return Ok(None);
    };
    validate_part_record(state, upload, number, &part.value)?;
    Ok(Some(part))
}

pub(super) fn validate_part_record(
    state: &crate::server::State,
    upload: &Upload,
    expected_number: i32,
    record: &PartRecord,
) -> S3Result<()> {
    if record.dataset != upload.dataset
        || record.part.version != 1
        || record.part.number != expected_number
        || record.part.bytes > state.config.limits.max_object_bytes
        || record.part.etag.len() != 32
        || !record
            .part
            .etag
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || record.part.checksums.len() > 5
    {
        return Err(s3s::s3_error!(InternalError));
    }
    crate::server::safe_id(&record.part.data)?;
    Ok(())
}
