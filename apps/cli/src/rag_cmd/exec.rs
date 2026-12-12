//! Cluster mTLS `:7000` (`AutoRagClient`) execution backend for `gamja rag ...`.

use super::parse::{ParsedRagCommand, RagAction};
use crate::remote::ConnectionFlags;
use contracts::auto_rag::rpc::{AutoRagRpcReq, AutoRagRpcResp};
use model::{Error, Result, time::now_ms};
use serde_json::json;

fn unexpected_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected Auto-RAG RPC reply (expected {expected})").into())
}

pub(super) fn execute(conn: &ConnectionFlags, cmd: ParsedRagCommand) -> Result<()> {
    let format = cmd.format;
    let client = conn.connect_agent_pool()?.autorag_client()?;
    match cmd.action {
        RagAction::Create(req) => {
            let policy = req.into_policy(now_ms())?;
            let policy_id = policy.policy_id.clone();
            match client.call(&AutoRagRpcReq::UpsertPolicy(policy.clone()))? {
                AutoRagRpcResp::Unit => {}
                _ => return Err(unexpected_reply("Unit")),
            }
            match client.call(&AutoRagRpcReq::GetStatus { policy_id })? {
                AutoRagRpcResp::Status(Some(mut status)) => {
                    status.policy = status.policy.masked();
                    format.present(&status)
                }
                AutoRagRpcResp::Status(None) => format.present(&json!({
                    "policy": policy.masked(),
                })),
                _ => Err(unexpected_reply("Status")),
            }
        }
        RagAction::List { bucket } => match client.call(&AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(policies) => {
                let mut out = Vec::new();
                for policy in policies {
                    if let Some(ref filter) = bucket
                        && policy.source_bucket != *filter
                    {
                        continue;
                    }
                    let masked = policy.masked();
                    let status = match client.call(&AutoRagRpcReq::GetStatus {
                        policy_id: masked.policy_id.clone(),
                    })? {
                        AutoRagRpcResp::Status(Some(mut st)) => {
                            st.policy = st.policy.masked();
                            serde_json::to_value(st).map_err(Error::backend)?
                        }
                        _ => json!({ "policy": masked }),
                    };
                    out.push(status);
                }
                format.present(&json!({ "policies": out }))
            }
            _ => Err(unexpected_reply("Policies")),
        },
        RagAction::Status { policy_id } => {
            match client.call(&AutoRagRpcReq::GetStatus { policy_id })? {
                AutoRagRpcResp::Status(Some(mut status)) => {
                    status.policy = status.policy.masked();
                    format.present(&status)
                }
                AutoRagRpcResp::Status(None) => Err(Error::NotFound),
                _ => Err(unexpected_reply("Status")),
            }
        }
        RagAction::Delete { policy_id } => match client.call(&AutoRagRpcReq::DeletePolicy {
            policy_id: policy_id.clone(),
        })? {
            AutoRagRpcResp::Unit => format.present(&json!({
                "deleted": true,
                "policy_id": policy_id,
            })),
            _ => Err(unexpected_reply("Unit")),
        },
        RagAction::BucketPut(req) => {
            match client.call(&AutoRagRpcReq::PutBucketAutoIndex(*req))? {
                AutoRagRpcResp::BucketAutoIndexStatus(status) => format.present(&status),
                _ => Err(unexpected_reply("BucketAutoIndexStatus")),
            }
        }
        RagAction::BucketStatus { bucket } => {
            match client.call(&AutoRagRpcReq::GetBucketAutoIndex { bucket })? {
                AutoRagRpcResp::BucketAutoIndexStatus(status) => format.present(&status),
                _ => Err(unexpected_reply("BucketAutoIndexStatus")),
            }
        }
        RagAction::BucketReconcile { bucket } => {
            match client.call(&AutoRagRpcReq::ReconcileBucketAutoIndex { bucket })? {
                AutoRagRpcResp::ReconcileBucketAutoIndex(report) => format.present(&report),
                _ => Err(unexpected_reply("ReconcileBucketAutoIndex")),
            }
        }
        RagAction::BucketDelete { bucket } => {
            match client.call(&AutoRagRpcReq::DeleteBucketAutoIndex {
                bucket: bucket.clone(),
            })? {
                AutoRagRpcResp::Unit => format.present(&json!({
                    "deleted": true,
                    "bucket": bucket,
                })),
                _ => Err(unexpected_reply("Unit")),
            }
        }
    }
}
