//! Object copy and SigV4 presign URL generation for User Space buckets.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserOpsService, now_secs},
};
use auth::{
    sigv4::{SigV4Credentials, SigV4PresignRequest, format_amz_date, presign_v4},
    sts::{IssueUserStsRequest, UserStsScope},
    user::storage::Storage,
};
use contracts::validation::{validate_bucket_name, validate_object_key};
use model::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyObjectRequest {
    pub source_bucket: String,
    pub source_key: String,
    pub dest_bucket: String,
    pub dest_key: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresignObjectRequest {
    pub bucket: String,
    pub key: String,
    pub method: String,
    pub expires_secs: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PresignObjectResponse {
    pub url: String,
    pub method: String,
    pub expires_at: u64,
    pub expires_secs: u64,
}

impl UserOpsService {
    pub async fn copy_object(
        &self,
        auth: &UserHttpAuth,
        req: CopyObjectRequest,
    ) -> ApiResult<Value> {
        validate_bucket_name(&req.source_bucket)?;
        validate_bucket_name(&req.dest_bucket)?;
        validate_object_key(&req.source_key)?;
        validate_object_key(&req.dest_key)?;

        self.require_authz(
            auth,
            "s3:GetObject",
            &format!("arn:aws:s3:::{}/{}", req.source_bucket, req.source_key),
            "object copy source read denied by IAM policy",
        )
        .await?;
        self.require_authz(
            auth,
            "s3:PutObject",
            &format!("arn:aws:s3:::{}/{}", req.dest_bucket, req.dest_key),
            "object copy destination write denied by IAM policy",
        )
        .await?;

        let version = match req
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => v.to_owned(),
            None => {
                let buckets = Arc::clone(&self.bucket_storage);
                let src_b = req.source_bucket.clone();
                let src_k = req.source_key.clone();
                tokio::task::spawn_blocking(move || buckets.stat(&src_b, &src_k))
                    .await
                    .map_err(|_| Error::ResourceExhausted("bucket stat failed".into()))??
                    .version
            }
        };

        if auth.cookie.is_empty() {
            let buckets = Arc::clone(&self.bucket_storage);
            let src_b = req.source_bucket.clone();
            let src_k = req.source_key.clone();
            let dst_b = req.dest_bucket.clone();
            let dst_k = req.dest_key.clone();
            let copied = tokio::task::spawn_blocking(move || {
                let cancel = std::sync::atomic::AtomicBool::new(false);
                buckets.copy(&src_b, &src_k, &version, &dst_b, &dst_k, &cancel)
            })
            .await
            .map_err(|_| Error::ResourceExhausted("bucket copy failed".into()))??;
            return Ok(serde_json::json!({
                "ok": true,
                "version": copied.version,
            }));
        }

        let payload = serde_json::json!({
            "operation": "copy",
            "share": req.source_bucket,
            "path": req.source_key,
            "version": version,
            "target_share": req.dest_bucket,
            "target": req.dest_key,
        });
        self.delegate_authority_post(auth, "/console/api/user/objects/command", &payload)
            .await
    }

    pub async fn presign_object(
        &self,
        auth: &UserHttpAuth,
        req: PresignObjectRequest,
    ) -> ApiResult<PresignObjectResponse> {
        validate_bucket_name(&req.bucket)?;
        validate_object_key(&req.key)?;
        if !(60..=604_800).contains(&req.expires_secs) {
            return Err(
                Error::InvalidArgument("expires_secs must be within 60..=604800".into()).into(),
            );
        }
        let method = req.method.trim().to_ascii_uppercase();
        let s3_action = match method.as_str() {
            "GET" => "s3:GetObject",
            "PUT" => "s3:PutObject",
            _ => {
                return Err(
                    Error::InvalidArgument("presign method must be GET or PUT".into()).into(),
                );
            }
        };
        self.require_authz(
            auth,
            s3_action,
            &format!("arn:aws:s3:::{}/{}", req.bucket, req.key),
            "presign denied for bucket or key",
        )
        .await?;
        let buckets = Arc::clone(&self.bucket_storage);
        let bucket_name = req.bucket.clone();
        let exists = tokio::task::spawn_blocking(move || {
            Ok::<_, Error>(
                buckets
                    .shares()
                    .into_iter()
                    .any(|s| s.id == bucket_name || s.name == bucket_name),
            )
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bucket lookup failed".into()))??;
        if !exists {
            return Err(Error::NotFound.into());
        }

        let sts_duration = req.expires_secs.clamp(900, 3_600);
        let now = now_secs();
        let (access_key, secret_key, session_token, expiration) = if auth.cookie.is_empty()
            && let (Some(ak), Some(cred)) = (&auth.signing_access_key, &auth.signing_credential)
        {
            (
                ak.clone(),
                cred.secret_key.expose_secret().to_owned(),
                cred.session_token.clone(),
                cred.expires_at
                    .unwrap_or_else(|| now.saturating_add(sts_duration)),
            )
        } else {
            let issued = self
                .authority
                .issue_user_sts(IssueUserStsRequest {
                    cookie: &auth.cookie,
                    csrf: &auth.csrf_token,
                    duration_seconds: sts_duration,
                    scope: UserStsScope::S3,
                    role_session_name: Some("console-presign"),
                })
                .await?;
            (
                issued.credentials.access_key_id,
                issued
                    .credentials
                    .secret_access_key
                    .expose_secret()
                    .to_owned(),
                Some(issued.credentials.session_token),
                issued.credentials.expiration,
            )
        };

        let sts_remaining = expiration.saturating_sub(now);
        if sts_remaining == 0 {
            return Err(Error::Unauthorized.into());
        }
        let effective_expires_secs = req.expires_secs.min(sts_remaining);
        let expires_at = now.saturating_add(effective_expires_secs);
        let amz_date = format_amz_date(now);
        let endpoint = self.endpoints.s3.as_deref().unwrap_or(&self.public_origin);
        let path = format!("/{}/{}", req.bucket, req.key);
        let url = presign_v4(SigV4PresignRequest {
            credentials: SigV4Credentials {
                access_key: &access_key,
                secret_key: &secret_key,
                region: "us-east-1",
                service: "s3",
            },
            session_token: session_token.as_deref(),
            method: &method,
            endpoint,
            path: &path,
            extra_query: &[],
            extra_headers: &[],
            amz_date: &amz_date,
            expires_secs: effective_expires_secs,
        })?;
        Ok(PresignObjectResponse {
            url,
            method,
            expires_at,
            expires_secs: effective_expires_secs,
        })
    }
}
