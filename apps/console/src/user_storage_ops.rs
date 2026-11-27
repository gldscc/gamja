#![forbid(unsafe_code)]
//! User Space Buckets, File Shares, and OCI Registry operations for `gamja-console` (Wave 2.5).

use crate::{
    encode_hex,
    http_router::user_routes::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService, now_secs, validate_segment},
    user_tables_ops::eval_effective_rules,
};
use auth::user::storage::{Storage, validate_path};
use contracts::ops::IlmAction;
use model::{Error, Result};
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

#[derive(Clone, Debug, Serialize)]
pub struct BucketIlmRuleSummary {
    pub id: String,
    pub prefix: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_days: Option<u32>,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct BucketQuotaIlmSummary {
    pub bucket: String,
    pub soft_bytes: Option<u64>,
    pub hard_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub object_count: Option<u64>,
    pub ilm_rules: Vec<BucketIlmRuleSummary>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameFileRequest {
    pub share: String,
    pub path: String,
    pub target: String,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRepositoryRequest {
    pub repository: String,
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

        let get_ok = self
            .authority
            .authorize_session(
                &auth.cookie,
                "s3:GetObject",
                &format!("arn:aws:s3:::{}/{}", req.source_bucket, req.source_key),
            )
            .await?;
        let put_ok = self
            .authority
            .authorize_session(
                &auth.cookie,
                "s3:PutObject",
                &format!("arn:aws:s3:::{}/{}", req.dest_bucket, req.dest_key),
            )
            .await?;
        if !get_ok || !put_ok {
            return Err(UserApiError::Forbidden("object copy denied by RBAC"));
        }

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
            return Err(Error::InvalidArgument("expires_secs must be within 60..=604800").into());
        }
        let method = req.method.trim().to_ascii_uppercase();
        let s3_action = match method.as_str() {
            "GET" => "s3:GetObject",
            "PUT" => "s3:PutObject",
            _ => return Err(Error::InvalidArgument("presign method must be GET or PUT").into()),
        };
        let allowed = self
            .authority
            .authorize_session(
                &auth.cookie,
                s3_action,
                &format!("arn:aws:s3:::{}/{}", req.bucket, req.key),
            )
            .await?;
        if !allowed {
            return Err(UserApiError::Forbidden("presign denied for bucket or key"));
        }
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

        let now = now_secs();
        let expires_at = now.saturating_add(req.expires_secs);
        let date_stamp = format_amz_date(now);
        let short_date = &date_stamp[..8];
        let base = self
            .endpoints
            .s3
            .as_deref()
            .unwrap_or(&self.public_origin)
            .trim_end_matches('/');
        let encoded_key = req
            .key
            .split('/')
            .map(|seg| url::form_urlencoded::byte_serialize(seg.as_bytes()).collect::<String>())
            .collect::<Vec<_>>()
            .join("/");
        let cred = format!("{}/{short_date}/us-east-1/s3/aws4_request", auth.principal);
        let canonical = format!(
            "{method}\n/{}/{encoded_key}\n{expires_at}\n{}",
            req.bucket, auth.principal
        );
        let sig = encode_hex(&self.hmac_sign(b"gamja-presign-v1", canonical.as_bytes())?);
        let encoded_cred: String = url::form_urlencoded::byte_serialize(cred.as_bytes()).collect();
        let url = format!(
            "{base}/{}/{encoded_key}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={encoded_cred}&X-Amz-Date={date_stamp}&X-Amz-Expires={}&X-Amz-SignedHeaders=host&X-Amz-Signature={sig}",
            req.bucket, req.expires_secs
        );
        Ok(PresignObjectResponse {
            url,
            method,
            expires_at,
            expires_secs: req.expires_secs,
        })
    }

    pub async fn bucket_summary(
        &self,
        auth: &UserHttpAuth,
        bucket: &str,
    ) -> ApiResult<BucketQuotaIlmSummary> {
        validate_bucket_name(bucket)?;
        let allowed = self
            .authority
            .authorize_session(
                &auth.cookie,
                "s3:ListBucket",
                &format!("arn:aws:s3:::{bucket}"),
            )
            .await?;
        if !allowed {
            return Err(UserApiError::Forbidden("bucket summary access denied"));
        }
        let buckets = Arc::clone(&self.bucket_storage);
        let b_name = bucket.to_owned();
        let (spaces, _) = tokio::task::spawn_blocking(move || {
            let exists = buckets
                .shares()
                .into_iter()
                .any(|s| s.id == b_name || s.name == b_name);
            if !exists {
                return Err(Error::NotFound);
            }
            buckets.collect_usage(Some(&[b_name]), 2048)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bucket summary failed".into()))??;

        let full_read = has_full_bucket_access(auth, bucket);
        let space = spaces.into_iter().next();
        let (used_bytes, object_count) = if full_read {
            (
                space.as_ref().and_then(|s| s.logical_bytes),
                space.as_ref().and_then(|s| s.item_count),
            )
        } else {
            (None, None)
        };

        let ops = Arc::clone(&self.ops);
        let bucket_owned = bucket.to_owned();
        let principal = auth.principal.clone();
        let (soft_bytes, hard_bytes, ilm_rules) = tokio::task::spawn_blocking(move || {
            let quotas = ops.list_quotas().unwrap_or_default();
            let matched_quota = quotas
                .iter()
                .find(|q| q.tenant_id == bucket_owned)
                .or_else(|| quotas.iter().find(|q| q.tenant_id == principal));
            let policies = ops.list_ilm().unwrap_or_default();
            let mut rules = Vec::new();
            let prefixed = format!("bucket:{bucket_owned}");
            for p in policies {
                if p.dataset == bucket_owned || p.dataset == prefixed || p.dataset == "*" {
                    for r in p.rules {
                        let (action, days) = match r.action {
                            IlmAction::TransitionCold { after_days } => {
                                ("transition_cold".to_owned(), Some(after_days))
                            }
                            IlmAction::Expire { after_days } => {
                                ("expire".to_owned(), Some(after_days))
                            }
                        };
                        rules.push(BucketIlmRuleSummary {
                            id: r.id,
                            prefix: r.prefix,
                            action,
                            after_days: days,
                            enabled: r.enabled,
                        });
                    }
                }
            }
            Ok::<_, Error>((
                matched_quota.map(|q| q.soft_bytes),
                matched_quota.map(|q| q.hard_bytes),
                rules,
            ))
        })
        .await
        .map_err(|_| Error::ResourceExhausted("quota/ilm lookup failed".into()))??;

        Ok(BucketQuotaIlmSummary {
            bucket: bucket.to_owned(),
            soft_bytes,
            hard_bytes,
            used_bytes,
            object_count,
            ilm_rules,
        })
    }

    pub async fn rename_file(
        &self,
        auth: &UserHttpAuth,
        req: RenameFileRequest,
    ) -> ApiResult<Value> {
        validate_segment(&req.share, "invalid share identifier")?;
        validate_path(&req.path)?;
        validate_path(&req.target)?;
        if req.path.is_empty() || req.target.is_empty() || req.path == req.target {
            return Err(Error::InvalidArgument(
                "source and target paths must be non-empty and distinct",
            )
            .into());
        }
        let rbac_configured = self.is_rbac_configured().await?;
        if rbac_configured && !auth.is_admin {
            let rules = auth.effective_rules();
            let share_ok = eval_effective_rules(rules, "shares", "get", &req.share);
            let del_ok = eval_effective_rules(
                rules,
                "files",
                "delete",
                &format!("{}/{}", req.share, req.path),
            );
            let put_ok = eval_effective_rules(
                rules,
                "files",
                "put",
                &format!("{}/{}", req.share, req.target),
            );
            if !share_ok || !del_ok || !put_ok {
                return Err(UserApiError::Forbidden("file rename denied by RBAC"));
            }
        }
        let version = match req
            .version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(v) => v.to_owned(),
            None => {
                let files = Arc::clone(&self.file_share_storage);
                let share = req.share.clone();
                let path = req.path.clone();
                tokio::task::spawn_blocking(move || files.stat(&share, &path))
                    .await
                    .map_err(|_| Error::ResourceExhausted("file stat failed".into()))??
                    .version
            }
        };
        let payload = serde_json::json!({
            "operation": "move",
            "share": req.share,
            "path": req.path,
            "version": version,
            "target": req.target,
        });
        self.delegate_authority_post(auth, "/console/api/user/files/command", &payload)
            .await
    }

    pub async fn create_repository(
        &self,
        auth: &UserHttpAuth,
        req: CreateRepositoryRequest,
    ) -> ApiResult<Value> {
        validate_repo_name(&req.repository)?;
        if let Some(range) = &auth.viewer_range {
            if !range.spaces.registry.configured {
                return Err(Error::NotFound.into());
            }
            if !range.spaces.registry.can_push
                || (self.is_rbac_configured().await?
                    && !auth.is_admin
                    && !eval_effective_rules(
                        auth.effective_rules(),
                        "registry",
                        "push",
                        &req.repository,
                    ))
            {
                return Err(UserApiError::Forbidden("registry push denied"));
            }
        }
        let payload = serde_json::json!({
            "operation": "create",
            "repository": req.repository,
        });
        self.delegate_authority_post(auth, "/console/api/user/registry/command", &payload)
            .await
    }
}

fn has_full_bucket_access(auth: &UserHttpAuth, bucket: &str) -> bool {
    let Some(range) = &auth.viewer_range else {
        return auth.is_admin;
    };
    let Some(target) = range
        .spaces
        .buckets
        .targets
        .iter()
        .find(|t| t.name == bucket || t.id == bucket)
    else {
        return auth.is_admin;
    };
    target.deny_patterns.is_empty()
        && target
            .allow_patterns
            .iter()
            .any(|p| p == "*" || p.ends_with(":*") || p.ends_with(&format!("{bucket}/*")))
}

fn validate_bucket_name(bucket: &str) -> Result<()> {
    if bucket.is_empty()
        || bucket.len() > 63
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(Error::InvalidArgument("invalid bucket name"));
    }
    Ok(())
}

fn validate_object_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > 4096
        || key.contains('\0')
        || key.split('/').any(|seg| seg == "..")
    {
        return Err(Error::InvalidArgument("invalid object key"));
    }
    Ok(())
}

fn validate_repo_name(repo: &str) -> Result<()> {
    if repo.is_empty()
        || repo.len() > 255
        || repo.starts_with('/')
        || repo.ends_with('/')
        || repo.contains("//")
        || repo
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || !repo.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/')
        })
    {
        return Err(Error::InvalidArgument("invalid OCI repository name"));
    }
    Ok(())
}

fn format_amz_date(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64 + 719_468;
    let era = days / 146_097;
    let day = days - era * 146_097;
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let mut y = year + era * 400;
    let doy = day - (365 * year + year / 4 - year / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    let s = seconds % 86_400;
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}
