//! Permission-scoped per-storage logical usage endpoint (`GET /console/api/user/usage`).
//! Strictly enforces the authenticated user's role policies before returning
//! any space entry or summary total. Storage adapters never receive identity claims.

mod collect;
mod scan;

use super::{Authority, Bytes, Error, Full, Response, Result, catalog_json};
use collect::{UsageCollectContext, collect_usage_report, unavailable_usage_report};
use contracts::usage::UsageScope;
use model::time::now_ms;
use std::collections::BTreeMap;

pub(super) const PAGE_LIMIT: usize = 64;

impl Authority {
    pub(super) async fn user_usage(&self, cookie: &str) -> Result<Response<Full<Bytes>>> {
        if self.config.ports.console.is_none() {
            return Err(Error::NotFound);
        }
        let _permit = self.enter()?;
        let (access, identity) = self.session_access_with_context(cookie, None).await?;

        let Some(usage_provider) = self.config.ports.user_usage.clone() else {
            return catalog_json(&unavailable_usage_report(now_ms()));
        };

        let bucket_read_only: BTreeMap<String, bool> = self
            .config
            .ports
            .user_catalog
            .as_ref()
            .map(|cat| {
                cat.buckets()
                    .into_iter()
                    .filter(|b| {
                        access.allows(
                            contracts::iam_actions::s3::LIST_BUCKET,
                            &format!("arn:aws:s3:::{b}"),
                        )
                    })
                    .map(|b| {
                        let arn = format!("arn:aws:s3:::{b}/*");
                        let ro = !access.allows(contracts::iam_actions::s3::PUT_OBJECT, &arn)
                            && !access.allows(contracts::iam_actions::s3::DELETE_OBJECT, &arn);
                        (b, ro)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let share_read_only: BTreeMap<String, bool> = self
            .config
            .ports
            .user_files
            .as_ref()
            .map(|files| {
                files
                    .shares()
                    .into_iter()
                    .filter(|s| access.allows_share("share", &s.id, ""))
                    .map(|s| {
                        let ro = s.read_only
                            || (!access.allows_share("put", &s.id, "")
                                && !access.allows_share("delete", &s.id, ""));
                        (s.id, ro)
                    })
                    .collect()
            })
            .unwrap_or_default();

        let can_catalog_registry = if let Some(reg) = &self.config.ports.user_registry {
            let role_allows = access.registry_only || access.allows_registry("catalog", "*");
            let grants_allow = identity
                .as_ref()
                .is_none_or(|id| reg.grants(id, None).catalog);
            role_allows && grants_allow
        } else {
            access.allows_registry("catalog", "*")
        };

        // Pass only target names (never identity claims) so providers avoid scanning
        // unauthorized buckets/shares when catalog/files ports are wired.
        let scope = UsageScope {
            buckets: self
                .config
                .ports
                .user_catalog
                .as_ref()
                .map(|_| bucket_read_only.keys().cloned().collect()),
            shares: self
                .config
                .ports
                .user_files
                .as_ref()
                .map(|_| share_read_only.keys().cloned().collect()),
            registries: if !can_catalog_registry {
                Some(Vec::new())
            } else {
                None
            },
        };

        let permit = self
            .catalog_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("usage workers busy".into()))?;

        let user_catalog = self.config.ports.user_catalog.clone();
        let user_files = self.config.ports.user_files.clone();
        let user_registry = self.config.ports.user_registry.clone();

        let report = tokio::task::spawn_blocking(move || -> Result<_> {
            let _permit = permit;
            collect_usage_report(UsageCollectContext {
                usage_provider: Some(usage_provider.as_ref()),
                user_catalog: user_catalog.as_deref(),
                user_files: user_files.as_deref(),
                user_registry: user_registry.as_deref(),
                access: &access,
                identity: identity.as_ref(),
                can_catalog_registry,
                bucket_read_only: &bucket_read_only,
                share_read_only: &share_read_only,
                scope: &scope,
            })
        })
        .await
        .map_err(|_| Error::ResourceExhausted("usage worker failed".into()))??;

        catalog_json(&report)
    }
}
