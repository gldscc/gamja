use std::collections::BTreeMap;

use contracts::table::{AttributeValue, KeyCondition, MAX_QUERY_LIMIT, QueryReq};
use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::common::{
    ListPartsPage, ListUploadsPage, MAX_LIST_PAGE, MAX_OBJECT_KEY_BYTES, list_parts_output,
    list_uploads_output, part_dto, upload_dto, validate_list_parts_bounds,
    validate_list_uploads_request,
};
use super::{records::*, *};
use crate::{Gateway, authentication::authorize};

pub(crate) async fn parts(
    gateway: &Gateway,
    req: S3Request<ListPartsInput>,
) -> S3Result<S3Response<ListPartsOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    authorize(&gateway.state, &req, &req.input.bucket, false)?;
    crate::server::safe_id(&req.input.upload_id)?;
    let (marker, max_parts) =
        validate_list_parts_bounds(req.input.part_number_marker, req.input.max_parts)?;
    let max = max_parts as usize;
    let id = req.input.upload_id;
    let lock = gateway.state.lock_upload(&id).await;
    let state = gateway.state.clone();
    let bucket = req.input.bucket;
    let key = req.input.key;
    let response = (bucket.clone(), key.clone(), id.clone());
    let (parts, is_truncated, next_marker) = gateway
        .blocking(move || {
            let _lock = lock;
            let upload = load_upload(&state, &id, &bucket, &key, &principal)?;
            if matches!(upload.value.phase, Phase::Done | Phase::Aborting) {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            if max == 0 {
                return Ok((Vec::new(), false, None));
            }
            let page_limit = (MAX_LIST_PAGE as usize).min(MAX_QUERY_LIMIT);
            let req_limit = (max + 1).min(page_limit);
            let page = state
                .s3_tables
                .client
                .tables()
                .query(&QueryReq {
                    table_id: state.s3_tables.parts,
                    index_name: None,
                    key_condition: KeyCondition {
                        expression: "upload_id = :id AND part_number > :m".to_owned(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([
                            (":id".to_owned(), AttributeValue::S(id.clone())),
                            (":m".to_owned(), AttributeValue::N(marker.to_string())),
                        ]),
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
            if page.items.len() > page_limit {
                return Err(s3s::s3_error!(InternalError));
            }
            let more = page.items.len() > max || page.last_evaluated_key.is_some();
            let mut parts = Vec::with_capacity(max);
            for item in page.items.into_iter().take(max) {
                let record = decode_item::<PartRecord>(&item)?;
                let number = record.value.part.number;
                validate_part_record(&state, &upload.value, number, &record.value)?;
                parts.push(part_dto(record.value.part));
            }
            let next = parts.last().and_then(|part| part.part_number);
            Ok((parts, more, next))
        })
        .await?;
    Ok(list_parts_output(ListPartsPage {
        bucket: response.0,
        key: response.1,
        upload_id: response.2,
        marker,
        max_parts,
        parts,
        is_truncated,
        next_marker,
    }))
}

pub(crate) async fn uploads(
    gateway: &Gateway,
    req: S3Request<ListMultipartUploadsInput>,
) -> S3Result<S3Response<ListMultipartUploadsOutput>> {
    let principal = crate::authentication::owner(&gateway.state, &req)?;
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let max_uploads = validate_list_uploads_request(&req)?;
    let max = max_uploads as usize;
    let bucket = req.input.bucket;
    let prefix = req.input.prefix.unwrap_or_default();
    let owner = principal.clone();
    let base = index_prefix(&bucket, &owner);
    let search = format!("{}{}", base, prefix.replace('\0', "\0\u{1}"));
    let after = req
        .input
        .key_marker
        .as_ref()
        .map(|key| {
            format!(
                "{}{}{}",
                base,
                ordered_key(key),
                req.input.upload_id_marker.as_deref().unwrap_or("~")
            )
        })
        .filter(|after| after >= &search);
    let req_branch = request_branch_scope()?;
    let state = gateway.state.clone();
    let outbucket = bucket.clone();
    let outprefix = prefix.clone();
    let (uploads, next) = gateway
        .blocking(move || {
            if max == 0 {
                return Ok((Vec::new(), None));
            }
            let page_limit = (MAX_LIST_PAGE as usize).min(MAX_QUERY_LIMIT);
            let req_limit = (max + 1).min(page_limit);
            let mut expr_vals = BTreeMap::from([(
                ":ds".to_owned(),
                AttributeValue::S(dataset_key_val(dataset.0)),
            )]);
            let key_expr = if let Some(after) = after.as_deref() {
                expr_vals.insert(":a".to_owned(), AttributeValue::S(after.to_owned()));
                "dataset_key = :ds AND object_sort > :a".to_owned()
            } else {
                expr_vals.insert(":s".to_owned(), AttributeValue::S(search.clone()));
                "dataset_key = :ds AND begins_with(object_sort, :s)".to_owned()
            };
            let page = state
                .s3_tables
                .client
                .tables()
                .query(&QueryReq {
                    table_id: state.s3_tables.uploads,
                    index_name: Some("by_dataset".to_owned()),
                    key_condition: KeyCondition {
                        expression: key_expr,
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: expr_vals,
                    },
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    scan_index_forward: true,
                    consistent_read: false,
                    limit: req_limit,
                    exclusive_start_key: None,
                })
                .map_err(error)?;
            if page.items.len() > page_limit {
                return Err(s3s::s3_error!(InternalError));
            }
            let mut matched = Vec::new();
            let mut hit_prefix_end = false;
            for item in page.items {
                let Some(AttributeValue::S(sort_k)) = item.get("object_sort") else {
                    return Err(s3s::s3_error!(InternalError));
                };
                if !sort_k.starts_with(&search) {
                    hit_prefix_end = true;
                    break;
                }
                matched.push((sort_k.clone(), item));
            }
            let more =
                !hit_prefix_end && (matched.len() > max || page.last_evaluated_key.is_some());
            let mut values = Vec::with_capacity(max);
            let mut last = None;
            for (key, item) in matched.into_iter().take(max) {
                let (object_key, id) = decode_index(&base, &key)?;
                last = Some((object_key.clone(), id.clone()));
                let upload = decode_item::<Upload>(&item)?;
                if object_sort_key(&upload.value) != key
                    || upload.value.session.bucket != bucket
                    || upload.value.session.owner != owner
                    || !object_key.starts_with(&prefix)
                {
                    return Err(s3s::s3_error!(InternalError));
                }
                if upload.value.session.branch != req_branch
                    || !matches!(upload.value.phase, Phase::Open | Phase::Completing { .. })
                {
                    continue;
                }
                values.push(upload_dto(object_key, id, upload.value.session.created));
            }
            Ok((values, if more { last } else { None }))
        })
        .await?;
    Ok(list_uploads_output(ListUploadsPage {
        bucket: outbucket,
        prefix: outprefix,
        max_uploads,
        uploads,
        next,
        key_marker: req.input.key_marker,
        upload_id_marker: req.input.upload_id_marker,
    }))
}

fn decode_index(base: &str, key: &str) -> S3Result<(String, String)> {
    let suffix = key
        .strip_prefix(base)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    let mut characters = suffix.chars();
    let mut decoded = String::new();
    loop {
        let character = characters
            .next()
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        if character != '\0' {
            decoded.push(character);
            continue;
        }
        match characters.next() {
            Some('\u{1}') => decoded.push('\0'),
            Some('\0') => break,
            _ => return Err(s3s::s3_error!(InternalError)),
        }
    }
    let id = characters.collect::<String>();
    crate::server::safe_id(&id)?;
    if decoded.len() > MAX_OBJECT_KEY_BYTES {
        return Err(s3s::s3_error!(InternalError));
    }
    Ok((decoded, id))
}
