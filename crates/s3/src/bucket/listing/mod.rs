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

pub(crate) async fn list(
    gateway: &Gateway,
    req: S3Request<ListObjectsV2Input>,
) -> S3Result<S3Response<ListObjectsV2Output>> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, false)?;
    let limit = req.input.max_keys.unwrap_or(1000);
    if !(0..=1000).contains(&limit) {
        return Err(s3s::s3_error!(InvalidArgument, "max-keys must be 0..=1000"));
    }
    let limit = (limit as usize).min(128);
    let bucket = req.input.bucket;
    let prefix = req.input.prefix.unwrap_or_default();
    let delimiter = req
        .input
        .delimiter
        .filter(|delimiter| !delimiter.is_empty());
    if prefix.len() > 4096
        || delimiter
            .as_ref()
            .is_some_and(|delimiter| delimiter.len() > 1024)
    {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let token = req.input.continuation_token;
    let start_after = req.input.start_after;
    let mut cursor = if let Some(token) = &token {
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
            || cursor.delimiter != delimiter
            || cursor.after.len() > 4096
            || cursor
                .skip_prefix
                .as_ref()
                .is_some_and(|prefix| prefix.len() > 4096)
        {
            return Err(s3s::s3_error!(InvalidArgument));
        }
        cursor
    } else {
        Cursor {
            bucket: bucket.clone(),
            prefix: prefix.clone(),
            delimiter: delimiter.clone(),
            after: start_after.clone().unwrap_or_default(),
            skip_prefix: None,
        }
    };
    let response_name = bucket.clone();
    let response_prefix = prefix.clone();
    let response_delimiter = delimiter.clone();
    let response_start = start_after.clone();
    let state = gateway.state.clone();
    let (contents, common_prefixes, next) = gateway
        .blocking(move || {
            let mut contents = Vec::new();
            let mut common_prefixes = Vec::new();
            let mut scanned = 0usize;
            let mut more = false;
            if limit == 0 {
                return Ok((contents, common_prefixes, None));
            }
            'pages: loop {
                let page = state
                    .storage
                    .list_objects(
                        dataset,
                        &prefix,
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
                    if object.key <= cursor.after || !object.key.starts_with(&prefix) {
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
                    let group = delimiter.as_ref().and_then(|delimiter| {
                        object.key[prefix.len()..].find(delimiter).map(|position| {
                            object.key[..prefix.len() + position + delimiter.len()].to_owned()
                        })
                    });
                    if let Some(group) = group {
                        if start_after.as_ref().is_none_or(|after| group > *after) {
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
                Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&cursor).map_err(|_| s3s::s3_error!(InternalError))?,
                ))
            } else {
                None
            };
            Ok((contents, common_prefixes, next))
        })
        .await?;
    let encoding = req.input.encoding_type;
    if encoding
        .as_ref()
        .is_some_and(|value| value.as_str() != "url")
    {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let mut output = ListObjectsV2Output {
        name: Some(response_name),
        prefix: Some(response_prefix),
        delimiter: response_delimiter,
        max_keys: Some(limit as i32),
        key_count: Some((contents.len() + common_prefixes.len()) as i32),
        continuation_token: token,
        is_truncated: Some(next.is_some()),
        next_continuation_token: next,
        contents: Some(contents),
        common_prefixes: Some(common_prefixes),
        encoding_type: encoding.clone(),
        start_after: response_start,
        ..Default::default()
    };
    if encoding.is_some() {
        output.prefix = output.prefix.map(|value| url_encode(&value));
        output.delimiter = output.delimiter.map(|value| url_encode(&value));
        output.start_after = output.start_after.map(|value| url_encode(&value));
        if let Some(contents) = output.contents.as_mut() {
            for object in contents {
                object.key = object.key.take().map(|key| url_encode(&key));
            }
        }
        if let Some(prefixes) = output.common_prefixes.as_mut() {
            for prefix in prefixes {
                prefix.prefix = prefix.prefix.take().map(|prefix| url_encode(&prefix));
            }
        }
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
    let names = if let Some(directory) = &gateway.state.config.bucket_directory {
        directory
            .containers(contracts::containers::Kind::Bucket)
            .map_err(crate::object::storage_error)?
            .into_iter()
            .map(|c| c.name)
            .collect::<Vec<_>>()
    } else {
        gateway.state.config.buckets.keys().cloned().collect()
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

pub(crate) fn url_encode(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(byte as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            output.push('%');
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    output
}
