use crate::{
    authentication::provider::S3AuthContext, authentication::resolve_bucket, server::State,
};
use auth::authz::{Authorizer, LazyResourceContext};
use contracts::{
    authz::{ContextNeeds, Principal},
    iam_actions::s3 as s3_act,
};
use model::{Error, encoding::percent_decode_form_utf8};
use std::borrow::Cow;

pub(super) fn action(operation: &str) -> Cow<'static, str> {
    match operation {
        "ListObjects" | "ListObjectsV2" | "HeadBucket" => Cow::Borrowed(s3_act::LIST_BUCKET),
        "ListObjectVersions" => Cow::Borrowed(s3_act::LIST_BUCKET_VERSIONS),
        "HeadObject" | "GetObject" => Cow::Borrowed(s3_act::GET_OBJECT),
        "PutObject"
        | "CreateMultipartUpload"
        | "UploadPart"
        | "CompleteMultipartUpload"
        | "CopyObject"
        | "UploadPartCopy" => Cow::Borrowed(s3_act::PUT_OBJECT),
        "DeleteObject" => Cow::Borrowed(s3_act::DELETE_OBJECT),
        "DeleteObjects" => Cow::Borrowed(s3_act::DELETE_OBJECTS),
        "CreateBucket" => Cow::Borrowed(s3_act::CREATE_BUCKET),
        "DeleteBucket" => Cow::Borrowed(s3_act::DELETE_BUCKET),
        "GetBucketLocation" => Cow::Borrowed(s3_act::GET_BUCKET_LOCATION),
        "AbortMultipartUpload" => Cow::Borrowed(s3_act::ABORT_MULTIPART_UPLOAD),
        "ListParts" => Cow::Borrowed(s3_act::LIST_MULTIPART_UPLOAD_PARTS),
        "ListMultipartUploads" => Cow::Borrowed(s3_act::LIST_BUCKET_MULTIPART_UPLOADS),
        "ListBuckets" => Cow::Borrowed(s3_act::LIST_ALL_MY_BUCKETS),
        "GetBucketPolicy" => Cow::Borrowed(s3_act::GET_BUCKET_POLICY),
        "PutBucketPolicy" => Cow::Borrowed(s3_act::PUT_BUCKET_POLICY),
        "DeleteBucketPolicy" => Cow::Borrowed(s3_act::DELETE_BUCKET_POLICY),
        "GetObjectTagging" => Cow::Borrowed(s3_act::GET_OBJECT_TAGGING),
        "PutObjectTagging" => Cow::Borrowed(s3_act::PUT_OBJECT_TAGGING),
        "DeleteObjectTagging" => Cow::Borrowed(s3_act::DELETE_OBJECT_TAGGING),
        "GetObjectAttributes" => Cow::Borrowed(s3_act::GET_OBJECT_ATTRIBUTES),
        operation => Cow::Owned(format!("s3:{operation}")),
    }
}

pub(super) fn resource(bucket: Option<&str>, key: Option<&str>) -> String {
    match (bucket, key) {
        (Some(bucket), Some(key)) => format!("arn:aws:s3:::{bucket}/{key}"),
        (Some(bucket), None) => format!("arn:aws:s3:::{bucket}"),
        _ => "*".to_owned(),
    }
}

pub(super) fn extract_list_params(
    op: &str,
    query: Option<&str>,
) -> (Option<String>, Option<String>, Option<u64>) {
    let mut prefix = None;
    let mut delimiter = None;
    let mut max_keys = None;
    if let Some(query) = query {
        for pair in query.split('&').filter(|part| !part.is_empty()) {
            let (raw_key, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
            match raw_key {
                "prefix" => prefix = percent_decode_form_utf8(raw_val).ok(),
                "delimiter" => delimiter = percent_decode_form_utf8(raw_val).ok(),
                "max-keys" => {
                    max_keys = percent_decode_form_utf8(raw_val)
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok());
                }
                _ => {}
            }
        }
    }
    if prefix.is_none()
        && matches!(
            op,
            "ListObjects" | "ListObjectsV2" | "ListMultipartUploads" | "ListObjectVersions"
        )
    {
        prefix = Some(String::new());
    }
    (prefix, delimiter, max_keys)
}

pub(super) fn load_object_tags_lazy(
    state: &State,
    bucket: Option<&str>,
    key: Option<&str>,
    needs: &ContextNeeds,
) -> model::Result<LazyResourceContext> {
    if !(needs.needs_existing_object_tags || needs.needs_resource_tags) {
        return Ok(LazyResourceContext::default());
    }
    let (Some(bucket), Some(key)) = (bucket, key) else {
        return Ok(LazyResourceContext::default());
    };
    let Ok(dataset) = resolve_bucket(state, bucket) else {
        return Ok(LazyResourceContext::default());
    };
    let info = match state.storage.head_object(dataset, key) {
        Ok(info) => info,
        Err(Error::NotFound) => return Ok(LazyResourceContext::default()),
        Err(err) => return Err(err),
    };
    let meta = crate::object::read_meta(&info)
        .map_err(|_| Error::Corruption("invalid object metadata".into()))?;
    Ok(LazyResourceContext {
        resource_tags: meta.metadata.clone(),
        existing_object_tags: meta.metadata,
        leading_keys: Vec::new(),
    })
}

pub(super) fn run_blocking_sync<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

pub(super) fn check_static_authorizer(
    authorizer: &Authorizer,
    bucket: Option<&str>,
    ctx: &S3AuthContext<'_>,
    require_allow: bool,
) -> model::Result<bool> {
    run_blocking_sync(|| {
        let has_resource_policy = bucket
            .map(|b| authorizer.store().get_resource_policy(b))
            .transpose()?
            .flatten()
            .is_some();
        if !require_allow && !has_resource_policy {
            return Ok(true);
        }
        let principal = Principal::anonymous();
        let decision =
            ctx.with_authz_request(None, |req| authorizer.authorize(&principal, &req))?;
        Ok(decision.is_allow())
    })
}
