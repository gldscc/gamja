//! Bucket usage, quota, and ILM lifecycle rule summaries for User Space buckets.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use auth::user::storage::Storage;
use contracts::{ops::IlmAction, validation::validate_bucket_name};
use model::Error;
use serde::Serialize;
use std::sync::Arc;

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

impl UserOpsService {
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
                matched_quota.map(|q| q.limits.soft_bytes),
                matched_quota.map(|q| q.limits.hard_bytes),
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
