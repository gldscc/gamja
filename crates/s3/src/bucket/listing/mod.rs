use base64::Engine;
use s3s::{S3Request, S3Response, S3Result, dto::*};
use serde::{Deserialize, Serialize};

use crate::{
    Gateway,
    authentication::authorize,
    object::{read_meta, storage_error, timestamp},
};

#[derive(Serialize, Deserialize)]
struct Cursor {
    bucket: String,
    prefix: String,
    delimiter: Option<String>,
    after: String,
    skip_prefix: Option<String>,
}

struct ParsedListRequest {
    bucket: String,
    prefix: String,
    delimiter: Option<String>,
    limit: usize,
    token: Option<String>,
    start_after: Option<String>,
    encoding: Option<EncodingType>,
    cursor: Cursor,
}

fn parse_list_request(input: ListObjectsV2Input) -> S3Result<ParsedListRequest> {
    let limit = input.max_keys.unwrap_or(1000);
    if !(0..=1000).contains(&limit) {
        return Err(s3s::s3_error!(InvalidArgument, "max-keys must be 0..=1000"));
    }
    let limit = (limit as usize).min(128);
    let bucket = input.bucket;
    let prefix = input.prefix.unwrap_or_default();
    let delimiter = input.delimiter.filter(|d| !d.is_empty());
    if prefix.len() > 4096 || delimiter.as_ref().is_some_and(|d| d.len() > 1024) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let encoding = input.encoding_type;
    if encoding
        .as_ref()
        .is_some_and(|value| value.as_str() != "url")
    {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let token = input.continuation_token;
    let start_after = input.start_after;
    let cursor = if let Some(token) = &token {
        decode_list_cursor(token, &bucket, &prefix, &delimiter)?
    } else {
        Cursor {
            bucket: bucket.clone(),
            prefix: prefix.clone(),
            delimiter: delimiter.clone(),
            after: start_after.clone().unwrap_or_default(),
            skip_prefix: None,
        }
    };
    Ok(ParsedListRequest {
        bucket,
        prefix,
        delimiter,
        limit,
        token,
        start_after,
        encoding,
        cursor,
    })
}

fn decode_list_cursor(
    token: &str,
    bucket: &str,
    prefix: &str,
    delimiter: &Option<String>,
) -> S3Result<Cursor> {
    if token.len() > 20000 {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| s3s::s3_error!(InvalidArgument, "Invalid continuation token"))?;
    let cursor: Cursor = serde_json::from_slice(&bytes)
        .map_err(|_| s3s::s3_error!(InvalidArgument, "Invalid continuation token"))?;
    if cursor.bucket != bucket
        || cursor.prefix != prefix
        || cursor.delimiter != *delimiter
        || cursor.after.len() > 4096
        || cursor.skip_prefix.as_ref().is_some_and(|p| p.len() > 4096)
    {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    Ok(cursor)
}

fn collect_list_page(
    state: &crate::server::State,
    dataset: model::DatasetId,
    prefix: &str,
    delimiter: Option<&str>,
    start_after: Option<&str>,
    limit: usize,
    mut cursor: Cursor,
) -> S3Result<(Vec<Object>, Vec<CommonPrefix>, Option<String>)> {
    let mut contents = Vec::new();
    let mut common_prefixes = Vec::new();
    if limit == 0 {
        return Ok((contents, common_prefixes, None));
    }
    let mut scanned = 0usize;
    let mut more = false;
    'pages: loop {
        let page = state
            .storage
            .list_objects(
                dataset,
                prefix,
                (!cursor.after.is_empty()).then_some(cursor.after.as_str()),
                128,
            )
            .map_err(storage_error)?;
        if page.objects.len() > 128 {
            return Err(s3s::s3_error!(InternalError));
        }
        if page.objects.is_empty() {
            break;
        }
        let page_len = page.objects.len();
        for (index, object) in page.objects.into_iter().enumerate() {
            if object.key <= cursor.after || !object.key.starts_with(prefix) {
                return Err(s3s::s3_error!(InternalError));
            }
            cursor.after = object.key.clone();
            scanned += 1;
            if cursor
                .skip_prefix
                .as_ref()
                .is_some_and(|skip| object.key.starts_with(skip))
            {
                continue;
            }
            cursor.skip_prefix = None;
            let group = delimiter.and_then(|delim| {
                object.key[prefix.len()..]
                    .find(delim)
                    .map(|pos| object.key[..prefix.len() + pos + delim.len()].to_owned())
            });
            if let Some(group) = group {
                if start_after.is_none_or(|after| group.as_str() > after) {
                    common_prefixes.push(CommonPrefix {
                        prefix: Some(group.clone()),
                    });
                }
                cursor.skip_prefix = Some(group);
            } else {
                let metadata = read_meta(&object)?;
                contents.push(Object {
                    key: Some(object.key),
                    size: Some(object.size as i64),
                    e_tag: Some(ETag::Strong(metadata.etag)),
                    last_modified: Some(timestamp(metadata.modified)),
                    ..Default::default()
                });
            }
            if contents.len() + common_prefixes.len() >= limit || scanned >= 1024 {
                more = index + 1 < page_len || page.next_cursor.is_some();
                break 'pages;
            }
        }
        if page.next_cursor.is_none() {
            break;
        }
        if scanned >= 1024 {
            more = true;
            break;
        }
    }
    let next = if more {
        Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&cursor).map_err(|_| s3s::s3_error!(InternalError))?),
        )
    } else {
        None
    };
    Ok((contents, common_prefixes, next))
}

fn apply_url_encoding(output: &mut ListObjectsV2Output) {
    output.prefix = output
        .prefix
        .take()
        .map(|value| model::encoding::uri_encode(value.as_bytes()));
    output.delimiter = output
        .delimiter
        .take()
        .map(|value| model::encoding::uri_encode(value.as_bytes()));
    output.start_after = output
        .start_after
        .take()
        .map(|value| model::encoding::uri_encode(value.as_bytes()));
    if let Some(contents) = output.contents.as_mut() {
        for object in contents {
            object.key = object
                .key
                .take()
                .map(|key| model::encoding::uri_encode(key.as_bytes()));
        }
    }
    if let Some(prefixes) = output.common_prefixes.as_mut() {
        for prefix in prefixes {
            prefix.prefix = prefix
                .prefix
                .take()
                .map(|prefix| model::encoding::uri_encode(prefix.as_bytes()));
        }
    }
}

pub(crate) async fn list(
    gateway: &Gateway,
    req: S3Request<ListObjectsV2Input>,
) -> S3Result<S3Response<ListObjectsV2Output>> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let parsed = parse_list_request(req.input)?;
    let response_prefix = parsed.prefix.clone();
    let response_delimiter = parsed.delimiter.clone();
    let response_start = parsed.start_after.clone();
    let state = gateway.state.clone();
    let (prefix, delimiter, start_after, limit, cursor) = (
        parsed.prefix,
        parsed.delimiter,
        parsed.start_after,
        parsed.limit,
        parsed.cursor,
    );
    let (contents, common_prefixes, next) = gateway
        .blocking(move || {
            collect_list_page(
                &state,
                dataset,
                &prefix,
                delimiter.as_deref(),
                start_after.as_deref(),
                limit,
                cursor,
            )
        })
        .await?;
    let mut output = ListObjectsV2Output {
        name: Some(parsed.bucket),
        prefix: Some(response_prefix),
        delimiter: response_delimiter,
        max_keys: Some(limit as i32),
        key_count: Some((contents.len() + common_prefixes.len()) as i32),
        continuation_token: parsed.token,
        is_truncated: Some(next.is_some()),
        next_continuation_token: next,
        contents: Some(contents),
        common_prefixes: Some(common_prefixes),
        encoding_type: parsed.encoding.clone(),
        start_after: response_start,
        ..Default::default()
    };
    if parsed.encoding.is_some() {
        apply_url_encoding(&mut output);
    }
    Ok(S3Response::new(output))
}

pub(crate) async fn buckets(
    gateway: &Gateway,
    req: S3Request<ListBucketsInput>,
) -> S3Result<S3Response<ListBucketsOutput>> {
    let prefix = req.input.prefix.clone().unwrap_or_default();
    let after = req.input.continuation_token.clone().unwrap_or_default();
    let maximum = req.input.max_buckets.unwrap_or(128);
    if maximum < 0 {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let maximum = (maximum as usize).min(128);
    if prefix.len() > 1024 || after.len() > 1024 {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let mut buckets = Vec::new();
    let mut next = None;
    let names = if let Some(directory) = &gateway.state.config.security.bucket_directory {
        directory
            .containers(contracts::containers::Kind::Bucket)
            .map_err(crate::object::storage_error)?
            .into_iter()
            .map(|c| c.name)
            .collect::<Vec<_>>()
    } else {
        gateway
            .state
            .config
            .security
            .buckets
            .keys()
            .cloned()
            .collect()
    };
    for bucket in names
        .iter()
        .filter(|bucket| bucket.starts_with(&prefix) && bucket.as_str() > after.as_str())
    {
        if !crate::authentication::allowed(
            &gateway.state,
            &req,
            "s3:ListBucket",
            Some(bucket),
            None,
        )
        .await?
        {
            continue;
        }
        if buckets.len() == maximum {
            next = buckets
                .last()
                .and_then(|bucket: &Bucket| bucket.name.clone());
            break;
        }
        buckets.push(Bucket {
            name: Some(bucket.clone()),
            ..Default::default()
        });
    }
    Ok(S3Response::new(ListBucketsOutput {
        buckets: Some(buckets),
        continuation_token: next,
        prefix: Some(prefix),
        ..Default::default()
    }))
}
