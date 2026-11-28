//! SigV4 signing lookup and current per-request authorization. No credential fallback in provider mode.
pub mod policy;
pub mod provider;
mod token;

use crate::server::State;
use model::DatasetId;
use s3s::{
    S3Request, S3Result,
    access::{S3Access, S3AccessContext},
    auth::Credentials,
};
use std::{borrow::Cow, sync::Arc};

#[derive(Clone)]
struct Identity {
    _lease: Option<Arc<dyn Send + Sync>>,
    access_key: String,
    principal: String,
    session_token: Option<String>,
}

pub(crate) struct Access(pub Arc<State>);

#[async_trait::async_trait]
impl S3Access for Access {
    async fn check(&self, context: &mut S3AccessContext<'_>) -> S3Result<()> {
        let credentials = context
            .credentials()
            .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
        let access_key = credentials.access_key.clone();
        let session_token = token::extract(context.headers(), context.uri())?;
        let bucket = context.s3_path().get_bucket_name();
        let key = context.s3_path().as_object().map(|(_, key)| key);
        let action = action(context.s3_op().name());
        let resource = resource(bucket, key);
        let identity = if let Some(provider) = &self.0.config.credential_provider {
            let (credential, policy) = match provider::take_request_credential(&access_key) {
                Some(session) => (session.credential, Some(session.policy)),
                None => (
                    provider::lookup(provider.as_ref(), &access_key).await?,
                    None,
                ),
            };
            if credential
                .expires_at
                .is_some_and(|expiry| expiry <= crate::object::now())
            {
                return Err(s3s::s3_error!(ExpiredToken));
            }
            match (
                credential.session_token.as_deref(),
                session_token.as_deref(),
            ) {
                (Some(expected), Some(supplied))
                    if constant_time_eq::constant_time_eq(
                        expected.as_bytes(),
                        supplied.as_bytes(),
                    ) => {}
                (None, None) => {}
                _ => return Err(s3s::s3_error!(InvalidToken)),
            }
            let allowed = if let Some(policy) = policy {
                policy(&action, &resource)
            } else {
                provider
                    .authorize(&access_key, session_token.as_deref(), &action, &resource)
                    .await
            }
            .map_err(provider_error)?;
            if !allowed {
                return Err(s3s::s3_error!(AccessDenied));
            }
            Identity {
                _lease: None,
                access_key: access_key.clone(),
                principal: credential.principal,
                session_token,
            }
        } else {
            if session_token.is_some() {
                return Err(s3s::s3_error!(InvalidToken));
            }
            if let Some(bucket) = bucket {
                static_authorize(
                    &self.0,
                    credentials,
                    bucket,
                    is_write(context.s3_op().name()),
                )?;
            } else if !self
                .0
                .config
                .credentials
                .iter()
                .any(|grant| grant.access_key == access_key && grant.read)
            {
                return Err(s3s::s3_error!(AccessDenied));
            }
            Identity {
                _lease: None,
                access_key: access_key.clone(),
                principal: access_key,
                session_token: None,
            }
        };
        check_policy(&self.0, credentials, &action, bucket, key)?;
        let mut identity = identity;
        if context.s3_op().name() != "CreateBucket"
            && context.s3_op().name() != "DeleteBucket"
            && let (Some(directory), Some(bucket)) = (&self.0.config.bucket_directory, bucket)
        {
            let dataset = directory
                .bucket(bucket)
                .map_err(crate::object::storage_error)?;
            identity._lease = Some(Arc::from(
                directory
                    .enter(dataset)
                    .map_err(crate::object::storage_error)?,
            ));
            if directory
                .bucket(bucket)
                .map_err(crate::object::storage_error)?
                != dataset
            {
                return Err(s3s::s3_error!(OperationAborted));
            }
        }
        context.extensions_mut().insert(identity);
        Ok(())
    }
}

fn is_write(operation: &str) -> bool {
    !matches!(
        operation,
        "GetObject"
            | "HeadObject"
            | "HeadBucket"
            | "ListObjects"
            | "ListObjectsV2"
            | "ListParts"
            | "ListMultipartUploads"
            | "GetBucketLocation"
    )
}
fn action(operation: &str) -> Cow<'static, str> {
    match operation {
        "ListObjects" | "ListObjectsV2" | "HeadBucket" => Cow::Borrowed("s3:ListBucket"),
        "HeadObject" | "GetObject" => Cow::Borrowed("s3:GetObject"),
        "PutObject"
        | "CreateMultipartUpload"
        | "UploadPart"
        | "CompleteMultipartUpload"
        | "CopyObject"
        | "UploadPartCopy" => Cow::Borrowed("s3:PutObject"),
        "DeleteObject" => Cow::Borrowed("s3:DeleteObject"),
        "DeleteObjects" => Cow::Borrowed("s3:DeleteObjects"),
        "CreateBucket" => Cow::Borrowed("s3:CreateBucket"),
        "DeleteBucket" => Cow::Borrowed("s3:DeleteBucket"),
        "GetBucketLocation" => Cow::Borrowed("s3:GetBucketLocation"),
        "AbortMultipartUpload" => Cow::Borrowed("s3:AbortMultipartUpload"),
        "ListParts" => Cow::Borrowed("s3:ListMultipartUploadParts"),
        "ListMultipartUploads" => Cow::Borrowed("s3:ListBucketMultipartUploads"),
        "ListBuckets" => Cow::Borrowed("s3:ListAllMyBuckets"),
        "GetBucketPolicy" => Cow::Borrowed("s3:GetBucketPolicy"),
        "PutBucketPolicy" => Cow::Borrowed("s3:PutBucketPolicy"),
        "DeleteBucketPolicy" => Cow::Borrowed("s3:DeleteBucketPolicy"),
        "GetObjectTagging" => Cow::Borrowed("s3:GetObjectTagging"),
        "PutObjectTagging" => Cow::Borrowed("s3:PutObjectTagging"),
        "DeleteObjectTagging" => Cow::Borrowed("s3:DeleteObjectTagging"),
        "GetObjectAttributes" => Cow::Borrowed("s3:GetObjectAttributes"),
        operation => Cow::Owned(format!("s3:{operation}")),
    }
}
fn resource(bucket: Option<&str>, key: Option<&str>) -> String {
    match (bucket, key) {
        (Some(bucket), Some(key)) => format!("arn:aws:s3:::{bucket}/{key}"),
        (Some(bucket), None) => format!("arn:aws:s3:::{bucket}"),
        _ => "*".to_owned(),
    }
}

pub(crate) fn check_policy(
    state: &State,
    credentials: &Credentials,
    action: &str,
    bucket: Option<&str>,
    key: Option<&str>,
) -> S3Result<()> {
    if let Some(policy) = state.config.policies.get(&credentials.access_key)
        && !policy.allows(action, &resource(bucket, key))
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(())
}

pub(crate) fn authorize<T>(
    state: &State,
    request: &S3Request<T>,
    bucket: &str,
    write: bool,
) -> S3Result<DatasetId> {
    if state.internal
        && let Some(web) = request.extensions.get::<crate::multipart::web::Identity>()
    {
        if web.target.namespace != bucket {
            return Err(s3s::s3_error!(AccessDenied));
        }
        return Ok(DatasetId(web.target.dataset));
    }
    let credentials = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if state.config.credential_provider.is_some() {
        validated_identity(request)?;
        resolve_bucket(state, bucket)
    } else {
        static_authorize(state, credentials, bucket, write)
    }
}
fn static_authorize(
    state: &State,
    credentials: &Credentials,
    bucket: &str,
    write: bool,
) -> S3Result<DatasetId> {
    let grant = state
        .config
        .credentials
        .iter()
        .find(|grant| grant.access_key == credentials.access_key)
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if !grant.buckets.iter().any(|allowed| allowed == bucket)
        || if write { !grant.write } else { !grant.read }
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    resolve_bucket(state, bucket)
}
fn validated_identity<T>(request: &S3Request<T>) -> S3Result<&Identity> {
    let identity = request
        .extensions
        .get::<Identity>()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if request
        .credentials
        .as_ref()
        .is_none_or(|credentials| credentials.access_key != identity.access_key)
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(identity)
}
pub(crate) fn owner<T>(state: &State, request: &S3Request<T>) -> S3Result<String> {
    if state.internal
        && let Some(web) = request.extensions.get::<crate::multipart::web::Identity>()
    {
        return Ok(web.target.owner.clone());
    }
    if state.config.credential_provider.is_some() {
        Ok(validated_identity(request)?.principal.clone())
    } else {
        Ok(request
            .credentials
            .as_ref()
            .ok_or_else(|| s3s::s3_error!(AccessDenied))?
            .access_key
            .clone())
    }
}

pub(crate) async fn allowed<T>(
    state: &State,
    request: &S3Request<T>,
    action: &str,
    bucket: Option<&str>,
    key: Option<&str>,
) -> S3Result<bool> {
    let credentials = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    if let Some(provider) = &state.config.credential_provider {
        let identity = validated_identity(request)?;
        if !provider
            .authorize(
                &identity.access_key,
                identity.session_token.as_deref(),
                action,
                &resource(bucket, key),
            )
            .await
            .map_err(provider_error)?
        {
            return Ok(false);
        }
    } else if let Some(bucket) = bucket
        && static_authorize(
            state,
            credentials,
            bucket,
            action != "s3:GetObject" && action != "s3:ListBucket",
        )
        .is_err()
    {
        return Ok(false);
    }
    Ok(check_policy(state, credentials, action, bucket, key).is_ok())
}
pub(crate) fn provider_error(error: model::Error) -> s3s::S3Error {
    match error {
        model::Error::NotFound => s3s::s3_error!(InvalidAccessKeyId),
        model::Error::ResourceExhausted(_) => s3s::s3_error!(SlowDown),
        _ => s3s::s3_error!(ServiceUnavailable),
    }
}

pub(crate) fn resolve_bucket(state: &State, bucket: &str) -> S3Result<DatasetId> {
    if let Some(directory) = &state.config.bucket_directory {
        directory.bucket(bucket).map_err(|e| match e {
            model::Error::NotFound => s3s::s3_error!(NoSuchBucket),
            e => crate::object::storage_error(e),
        })
    } else {
        state
            .config
            .buckets
            .get(bucket)
            .copied()
            .ok_or_else(|| s3s::s3_error!(NoSuchBucket))
    }
}
pub(crate) fn lease<T>(request: &S3Request<T>) -> Option<Arc<dyn Send + Sync>> {
    request
        .extensions
        .get::<Identity>()
        .and_then(|i| i._lease.clone())
        .or_else(|| {
            request
                .extensions
                .get::<crate::multipart::web::Identity>()
                .and_then(|i| i.target.lease.clone())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_s3_actions_use_static_borrowed_strings_without_allocation() {
        let cases = [
            ("ListObjects", "s3:ListBucket"),
            ("ListObjectsV2", "s3:ListBucket"),
            ("HeadBucket", "s3:ListBucket"),
            ("HeadObject", "s3:GetObject"),
            ("GetObject", "s3:GetObject"),
            ("PutObject", "s3:PutObject"),
            ("CreateMultipartUpload", "s3:PutObject"),
            ("UploadPart", "s3:PutObject"),
            ("CompleteMultipartUpload", "s3:PutObject"),
            ("CopyObject", "s3:PutObject"),
            ("UploadPartCopy", "s3:PutObject"),
            ("DeleteObject", "s3:DeleteObject"),
            ("DeleteObjects", "s3:DeleteObjects"),
            ("CreateBucket", "s3:CreateBucket"),
            ("DeleteBucket", "s3:DeleteBucket"),
            ("GetBucketLocation", "s3:GetBucketLocation"),
            ("AbortMultipartUpload", "s3:AbortMultipartUpload"),
            ("ListParts", "s3:ListMultipartUploadParts"),
            ("ListMultipartUploads", "s3:ListBucketMultipartUploads"),
            ("ListBuckets", "s3:ListAllMyBuckets"),
            ("GetBucketPolicy", "s3:GetBucketPolicy"),
            ("PutBucketPolicy", "s3:PutBucketPolicy"),
            ("DeleteBucketPolicy", "s3:DeleteBucketPolicy"),
            ("GetObjectTagging", "s3:GetObjectTagging"),
            ("PutObjectTagging", "s3:PutObjectTagging"),
            ("DeleteObjectTagging", "s3:DeleteObjectTagging"),
            ("GetObjectAttributes", "s3:GetObjectAttributes"),
        ];
        for (op, expected) in cases {
            let resolved = action(op);
            assert!(
                matches!(resolved, Cow::Borrowed(_)),
                "expected static borrowed action for {op}"
            );
            assert_eq!(resolved.as_ref(), expected);
        }

        let custom = action("CustomOperation");
        assert!(matches!(custom, Cow::Owned(_)));
        assert_eq!(custom.as_ref(), "s3:CustomOperation");
    }
}
