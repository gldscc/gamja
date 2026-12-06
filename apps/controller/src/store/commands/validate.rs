use contracts::{auto_rag::validate_policy_id, controller::AdminOpKind};
use model::Result;
use std::fmt;

use super::{
    domain::{CommandDomain, ControllerCommand},
    types::RejectedKind,
};

/// Validate an Auto-RAG identifier (`policy_id` or `entry_id`).
pub(in crate::store) fn validate_autorag_id(id: &str) -> std::result::Result<(), &'static str> {
    validate_policy_id(id).map_err(|_| "invalid Auto-RAG policy_id")
}

impl ControllerCommand {
    /// Validate stateless command invariants, returning a structured rejection reason on failure.
    pub(in crate::store) fn validate_payload(
        &self,
    ) -> std::result::Result<(), (RejectedKind, String)> {
        self.validate_payload_with_loopback(false)
    }

    /// Validate stateless command invariants with explicit loopback webhook opt-in.
    pub(in crate::store) fn validate_payload_with_loopback(
        &self,
        allow_loopback_hooks: bool,
    ) -> std::result::Result<(), (RejectedKind, String)> {
        match self.domain() {
            CommandDomain::Control => self.validate_control(allow_loopback_hooks),
            CommandDomain::Pki => self.validate_pki(),
            CommandDomain::Topology => self.validate_topology(),
            CommandDomain::Tables => self.validate_tables(),
            CommandDomain::Ops => self.validate_ops(allow_loopback_hooks),
            CommandDomain::Branches => self.validate_branches(),
            CommandDomain::Projections => self.validate_projections(),
            CommandDomain::AutoRag => self.validate_autorag(),
            CommandDomain::Shield => self.validate_shield(),
        }
    }

    /// Public validation entrypoint returning `model::Result<()>`.
    pub fn validate(&self) -> Result<()> {
        self.validate_payload()
            .map_err(|(kind, message)| kind.into_error(message))
    }

    fn validate_control(
        &self,
        allow_loopback_hooks: bool,
    ) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::Noop => Ok(()),
            Self::Deduplicated(inner) => {
                contracts::controller::validate_request_id(&inner.request_id)
                    .map_err(map_invalid_arg)?;
                if matches!(inner.command, Self::Deduplicated(_)) {
                    return Err(invalid_domain_arg(
                        "nested deduplicated command is disallowed",
                    ));
                }
                if inner
                    .reply_json
                    .as_ref()
                    .is_some_and(|reply| reply.len() > 64 * 1024)
                {
                    return Err(invalid_domain_arg("cached reply_json exceeds 64 KiB bound"));
                }
                inner
                    .command
                    .validate_payload_with_loopback(allow_loopback_hooks)
            }
            Self::Batch { commands } => {
                for cmd in commands {
                    cmd.validate_payload_with_loopback(allow_loopback_hooks)?;
                }
                Ok(())
            }
            _ => Err(invalid_domain_arg("unexpected non-control command")),
        }
    }

    fn validate_pki(&self) -> std::result::Result<(), (RejectedKind, String)> {
        let _ = self;
        Ok(())
    }

    fn validate_topology(&self) -> std::result::Result<(), (RejectedKind, String)> {
        if let Self::UpsertPlacementPolicy { policy, .. } = self {
            policy.validate().map_err(map_invalid_arg)?;
        }
        Ok(())
    }

    fn validate_tables(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::CreateTable {
                schema,
                directory,
                replica_groups,
                ..
            } => {
                schema.validate().map_err(map_invalid_arg)?;
                directory.validate().map_err(map_invalid_arg)?;
                if directory.table_id != schema.id {
                    return Err(invalid_domain_arg(
                        "partition directory table_id mismatches table schema id",
                    ));
                }
                for group in replica_groups {
                    group.validate().map_err(map_invalid_arg)?;
                }
                Ok(())
            }
            Self::FlipPartitionDirectory {
                table_id,
                directory,
                replica_groups,
                ..
            } => {
                table_id.validate().map_err(map_invalid_arg)?;
                directory.validate().map_err(map_invalid_arg)?;
                if directory.table_id != *table_id {
                    return Err(invalid_domain_arg(
                        "partition directory table_id mismatches target table_id",
                    ));
                }
                for group in replica_groups {
                    group.validate().map_err(map_invalid_arg)?;
                }
                Ok(())
            }
            Self::DeleteTable { .. } => Ok(()),
            _ => Err(invalid_domain_arg("unexpected non-tables command")),
        }
    }

    fn validate_ops(
        &self,
        allow_loopback_hooks: bool,
    ) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::RecordOutboxEvent { event, .. } => event.validate().map_err(map_invalid_arg),
            Self::UpsertHook { hook, .. } => hook
                .validate_with_loopback(allow_loopback_hooks)
                .map_err(map_invalid_arg),
            Self::UpsertTenantQuota { quota, .. } => quota.validate().map_err(map_invalid_arg),
            Self::UpsertIlmPolicy { policy, .. } => policy.validate().map_err(map_invalid_arg),
            Self::UpsertSnapshotSchedule { schedule, .. } => {
                schedule.validate().map_err(map_invalid_arg)
            }
            Self::SetScrubIops { config, .. } => (AdminOpKind::AdjustScrubIops {
                target_node_id: config.target_node_id.clone(),
                iops_limit: config.iops_limit,
            })
            .validate()
            .map_err(map_invalid_arg),
            Self::SetRebalanceThrottle { config, .. } => (AdminOpKind::SetRebalanceThrottle {
                target: config.target.clone(),
                mbps: config.mbps,
            })
            .validate()
            .map_err(map_invalid_arg),
            _ => Ok(()),
        }
    }

    fn validate_branches(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::CreateBranch { req, .. } => req.validate().map_err(map_invalid_arg),
            Self::MergeBranch { req, .. } => req.validate().map_err(map_invalid_arg),
            Self::DeleteBranch { req, .. } => req.validate().map_err(map_invalid_arg),
            _ => Err(invalid_domain_arg("unexpected non-branches command")),
        }
    }

    fn validate_projections(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::CreateProjection { req, .. } => req.validate().map_err(map_invalid_arg),
            Self::DeleteProjection { req, .. } => req.validate().map_err(map_invalid_arg),
            _ => Err(invalid_domain_arg("unexpected non-projections command")),
        }
    }

    fn validate_autorag(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::UpsertAutoRagPolicy { req, now_ms, .. } => {
                let policy = req.clone().into_policy(*now_ms).map_err(map_invalid_arg)?;
                policy.validate().map_err(map_invalid_arg)
            }
            Self::DeleteAutoRagPolicy { policy_id, .. } => {
                validate_autorag_id(policy_id).map_err(invalid_domain_arg)
            }
            Self::RecordAutoRagStatus {
                stats, upsert_dlq, ..
            } => {
                if let Some(s) = stats {
                    validate_autorag_id(&s.policy_id).map_err(invalid_domain_arg)?;
                }
                for entry in upsert_dlq {
                    validate_autorag_id(&entry.policy_id).map_err(invalid_domain_arg)?;
                    validate_autorag_id(&entry.entry_id).map_err(invalid_domain_arg)?;
                }
                Ok(())
            }
            Self::ReplayAutoRagDlq(cmd) => {
                if let Some(pid) = cmd.policy_id.as_deref() {
                    validate_autorag_id(pid).map_err(invalid_domain_arg)?;
                }
                if let Some(eid) = cmd.entry_id.as_deref() {
                    validate_autorag_id(eid).map_err(invalid_domain_arg)?;
                }
                Ok(())
            }
            _ => Err(invalid_domain_arg("unexpected non-autorag command")),
        }
    }

    fn validate_shield(&self) -> std::result::Result<(), (RejectedKind, String)> {
        match self {
            Self::UpsertShieldPolicy { policy, .. } => policy.validate().map_err(map_invalid_arg),
            Self::SealWormSnapshot { lock, .. } => lock.validate().map_err(map_invalid_arg),
            Self::DeleteWormSnapshot { .. } => Ok(()),
            Self::RestoreWormSnapshot(cmd) => {
                if cmd.target_scope.trim().is_empty() || cmd.reason.trim().is_empty() {
                    return Err(invalid_domain_arg(
                        "restore target_scope and reason must be non-empty",
                    ));
                }
                Ok(())
            }
            Self::QuarantinePrincipal { record, .. } => record.validate().map_err(map_invalid_arg),
            Self::UnquarantinePrincipal { principal_id, .. } => {
                if principal_id.trim().is_empty() {
                    return Err(invalid_domain_arg("principal_id must be non-empty"));
                }
                Ok(())
            }
            _ => Err(invalid_domain_arg("unexpected non-shield command")),
        }
    }
}

fn invalid_domain_arg(message: impl Into<String>) -> (RejectedKind, String) {
    (RejectedKind::InvalidArgument, message.into())
}

fn map_invalid_arg(err: impl fmt::Display) -> (RejectedKind, String) {
    (RejectedKind::InvalidArgument, err.to_string())
}
