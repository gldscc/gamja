#![forbid(unsafe_code)]
//! Controller quota snapshot synchronization for [`AgentQuotaRuntime`].

use super::{AgentQuotaRuntime, parse_quota_scope};
use contracts::ops::TenantQuota;
use model::{Result, time::now_ms};
use pool::{QuotaRule, QuotaScope};
use std::{collections::BTreeSet, sync::atomic::Ordering};
use transport::ControllerClient;

impl AgentQuotaRuntime {
    /// Atomically replace active quota rules from a controller `TenantQuota` snapshot.
    ///
    /// Existing byte counters and unchanged token buckets are preserved for retained scopes;
    /// newly added scopes matching an existing container are seeded from tracked dataset usage.
    pub fn sync_from_quotas(&self, quotas: &[TenantQuota]) -> Result<usize> {
        let mut mapped: Vec<(QuotaScope, QuotaRule)> = Vec::with_capacity(quotas.len());
        for quota in quotas {
            quota.validate()?;
            let scope = parse_quota_scope(&quota.tenant_id);
            let rule = quota.limits.to_pool_rule();
            rule.validate()?;
            mapped.push((scope, rule));
        }

        let existing: BTreeSet<QuotaScope> = self.enforcer.active_scopes().into_iter().collect();
        let ts = now_ms();
        self.enforcer.sync_rules(&mapped, ts)?;
        for (scope, _) in &mapped {
            if !existing.contains(scope)
                && let Some(bytes) = self.tracked_bytes_for_scope(scope)
                && bytes > 0
            {
                self.enforcer.set_usage(scope, bytes, bytes);
            }
        }
        self.last_sync_ok_ms.store(ts, Ordering::Release);
        Ok(mapped.len())
    }

    /// Pull the latest `TenantQuota` rules from `gamja-controller`.
    ///
    /// Fail-safe on transient outages or invalid payloads: preserves all last-known rules
    /// untouched and returns `false` so the caller retries on the next tick.
    pub fn sync_from_controller(&self, controller: &ControllerClient) -> bool {
        let quotas = match controller.list_tenant_quotas() {
            Ok(q) => q,
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "controller quota sync failed; preserving last-known rules",
                    &[model::log::Field::display("error", &err)],
                );
                return false;
            }
        };
        match self.sync_from_quotas(&quotas) {
            Ok(_) => true,
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "controller quota snapshot invalid; preserving last-known rules",
                    &[model::log::Field::display("error", &err)],
                );
                false
            }
        }
    }
}
