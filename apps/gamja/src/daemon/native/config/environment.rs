//! Deterministic typed environment overlays; errors never include environment values.
use model::{Error, Result};
use serde_json::Value;
use std::{collections::BTreeMap, ffi::OsString};
pub(super) const MAX_BYTES: usize = 256 * 1024;
const PREFIX: &str = "GAMJA_CONFIG__";
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    String,
    Number,
    Bool,
    Array,
    Object,
}
pub(super) fn kind(path: &[String]) -> Option<Kind> {
    use Kind::*;
    let names: Vec<_> = path.iter().map(|value| value.as_str()).collect();
    Some(match names.as_slice() {
        ["devices"] => Array,
        ["endpoints"] => Object,
        ["endpoints", "trusted_proxy_ips" | "trusted_proxy_cidrs"] => Array,
        [
            "endpoints",
            "public_origin" | "console_origin" | "s3_origin" | "registry_origin",
        ] => String,
        ["control_socket" | "control_plane" | "expected_pool_id" | "approval_directory"] => String,
        ["max_blocking_workers" | "drain_timeout_seconds"] => Number,
        ["limits" | "storage" | "auth" | "s3" | "registry" | "nfs" | "health" | "console"] => {
            Object
        }
        ["block" | "object_routing" | "replication"] => Object,
        [
            "replication",
            "replica_id" | "group_id" | "node" | "rack" | "role" | "bind" | "token_file"
            | "shard_directory" | "catchup_directory",
        ] => String,
        [
            "replication",
            "term" | "max_catchup_bytes" | "rpc_timeout_ms",
        ] => Number,
        ["replication", "peers" | "backing_devices"] => Array,
        ["replication", "tls" | "erasure" | "reconcile"] => Object,
        [
            "replication",
            "tls",
            "ca_file"
            | "certificate_file"
            | "key_file"
            | "client_certificate_file"
            | "client_key_file",
        ] => String,
        ["replication", "erasure", "kind"] => String,
        [
            "replication",
            "erasure",
            "data_shards" | "parity_shards" | "local_parities" | "global_parities",
        ] => Number,
        [
            "replication",
            "reconcile",
            "grace_window_secs"
            | "max_repair_bytes_per_sec"
            | "max_unhealthy_node_bps"
            | "max_stripes_per_sweep"
            | "sweep_interval_ms",
        ] => Number,
        ["replication", "reconcile", "verify_checksums_on_scrub"] => Bool,
        ["block" | "nfs", "pool"] => Object,
        ["block" | "nfs", "pool", "devices"] => Array,
        ["block" | "nfs", "pool", "approval_directory"] => String,
        ["block" | "nfs", "pool", "memory_bytes"] => Number,
        ["block", "bind" | "token_file" | "writer" | "admin_identity"] => String,
        ["block", "security" | "relocation_target"] => Object,
        [
            "block",
            "relocation_target",
            "address" | "pool" | "token_file" | "ca_file" | "certificate_file" | "key_file",
        ] => String,
        [
            "block",
            "security",
            "mode" | "writer" | "certificate_file" | "key_file" | "client_ca_file",
        ] => String,
        ["block", "shard"] => Number,
        ["block", "cold"] => Object,
        ["block", "cold", "adaptive"] => Bool,
        ["block", "cold", "frame_bytes" | "min_idle_seconds"] => Number,
        ["block", "coalesce_writes"] => Bool,
        ["object_routing", "epoch"] => Number,
        ["object_routing", "datasets" | "pools"] => Array,
        ["object_routing", "owner"] => Object,
        [
            "object_routing",
            "owner",
            "bind" | "token_file" | "transfer_public_key_file" | "start" | "end",
        ] => String,
        ["object_routing", "owner", "dataset" | "max_stream_bytes"] => Number,
        ["object_routing", "owner", "tls"] => Object,
        [
            "object_routing",
            "owner",
            "tls",
            "certificate_file" | "key_file" | "ca_file",
        ] => String,
        [
            "limits",
            "memory_bytes"
            | "cache_bytes"
            | "max_read_views"
            | "max_write_waiters"
            | "max_write_operations"
            | "max_write_bytes"
            | "max_result_bytes"
            | "max_transfer_bytes",
        ] => Number,
        [
            "storage",
            "small_object_threshold_bytes" | "journal_wait_ms",
        ] => Number,
        ["storage", "coordinated_io"] => Bool,
        ["registry", "bind" | "public_origin" | "work_directory"] => String,
        ["registry", "allow_insecure_loopback"] => Bool,
        [
            "registry",
            "roles" | "trusted_proxy_ips" | "trusted_proxy_cidrs",
        ] => Array,
        [
            "registry",
            "max_connections"
            | "max_active_requests"
            | "stream_buffer_bytes"
            | "stream_buffer_count"
            | "storage_workers"
            | "request_timeout_seconds"
            | "max_blob_bytes"
            | "max_manifest_bytes"
            | "manifest_memory_bytes"
            | "max_patch_bytes"
            | "max_uploads"
            | "max_spool_bytes"
            | "upload_ttl_seconds",
        ] => Number,
        ["s3", "bind" | "work_directory"] => String,
        ["s3", "buckets"] => Object,
        ["s3", "staged_credits"] => Bool,
        [
            "s3",
            "max_connections"
            | "max_active_requests"
            | "stream_buffer_bytes"
            | "stream_buffer_count"
            | "storage_workers"
            | "read_workers"
            | "max_object_bytes"
            | "max_spool_bytes"
            | "request_timeout_seconds"
            | "max_multipart_uploads"
            | "multipart_ttl_seconds",
        ] => Number,
        ["nfs", "bind" | "public_host"] => String,
        ["nfs", "public_port"] => Number,
        ["nfs", "allowed_peers"] => Array,
        [
            "nfs",
            "create" | "root_squash" | "read_only" | "cross_inode_write_groups",
        ] => Bool,
        [
            "nfs",
            "dataset" | "max_connections" | "lease_seconds" | "max_clients" | "max_states"
            | "max_io_bytes" | "max_replay_bytes" | "root_mode" | "root_uid" | "root_gid",
        ] => Number,
        ["health", "bind"] => String,
        ["console", "enabled"] => Bool,
        ["console", "upload_work_directory"] => String,
        [
            "console",
            "max_upload_bytes"
            | "max_pending_upload_bytes"
            | "max_upload_sessions"
            | "upload_ttl_seconds",
        ] => Number,
        ["console", "join_candidates"] => Array,
        [
            "console",
            "interval_seconds"
            | "history_samples"
            | "maintenance_timeout_seconds"
            | "copy_bytes_per_second",
        ] => Number,
        [
            "auth",
            "bind" | "public_origin" | "bootstrap_admin_password_env",
        ] => String,
        ["auth", "rbac"] => Object,
        ["auth", "rbac", "scopes"] => Array,
        ["auth", "rbac", "policy_csv" | "default_role"] => String,
        ["auth", "allow_insecure_loopback"] => Bool,
        [
            "auth",
            "trusted_proxy_ips" | "trusted_proxy_cidrs" | "mapping_files",
        ] => Array,
        [
            "auth",
            "session_ttl_seconds"
            | "credential_max_ttl_seconds"
            | "max_sessions"
            | "max_credentials"
            | "max_flows",
        ] => Number,
        ["auth", "oidc"] => Object,
        ["auth", "oidc", "issuer" | "client_id" | "client_secret_env"] => String,
        ["auth", "oidc", "client_secret_post"] => Bool,
        [
            "auth",
            "oidc",
            "allowed_algorithms" | "scopes" | "approved_endpoint_origins",
        ] => Array,
        [
            "auth",
            "oidc",
            "cache_ttl_seconds" | "refresh_cooldown_seconds",
        ] => Number,
        _ => return None,
    })
}
pub(super) fn apply<I>(root: &mut Value, environment: I, source_bytes: usize) -> Result<()>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    // Unknown source fields cannot disappear merely because a parent is replaced by an override.
    validate_fields(root, &mut Vec::new())?;
    let mut total = source_bytes;
    let mut changes = BTreeMap::<Vec<String>, Value>::new();
    for (name, value) in environment {
        if !name.as_encoded_bytes().starts_with(PREFIX.as_bytes()) {
            continue;
        }
        total = total
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .filter(|n| *n <= MAX_BYTES)
            .ok_or(Error::InvalidArgument(
                "native configuration and overrides exceed256KiB",
            ))?;
        if changes.len() >= 256 {
            return Err(Error::InvalidArgument(
                "too many native environment overrides",
            ));
        }
        let name = name
            .to_str()
            .ok_or(Error::InvalidArgument("native override name is not UTF8"))?;
        let value = value
            .to_str()
            .ok_or(Error::InvalidArgument("native override value is not UTF8"))?;
        let fields = &name[PREFIX.len()..];
        if fields.split("__").count() > 3
            || fields
                .split("__")
                .any(|field| field.is_empty() || field.len() > 128)
        {
            return Err(Error::InvalidArgument(
                "invalid native environment override path",
            ));
        }
        let path: Vec<String> = fields.split("__").map(str::to_ascii_lowercase).collect();
        let kind = kind(&path).ok_or(Error::InvalidArgument(
            "unknown native environment override field",
        ))?;
        let parsed = if value.trim() == "null" {
            Value::Null
        } else if kind == Kind::String && !value.trim_start().starts_with('"') {
            Value::String(value.into())
        } else {
            serde_json::from_str(value)
                .map_err(|_| Error::InvalidArgument("invalid typed native environment override"))?
        };
        if !parsed.is_null()
            && !match kind {
                Kind::String => parsed.is_string(),
                Kind::Number => parsed.is_number(),
                Kind::Bool => parsed.is_boolean(),
                Kind::Array => parsed.is_array(),
                Kind::Object => parsed.is_object(),
            }
        {
            return Err(Error::InvalidArgument(
                "native environment override has wrong type",
            ));
        }
        if changes.insert(path, parsed).is_some() {
            return Err(Error::InvalidArgument(
                "duplicate native environment override field",
            ));
        }
    }
    let mut previous: Option<&Vec<String>> = None;
    for path in changes.keys() {
        if previous.is_some_and(|before| path.starts_with(before)) {
            return Err(Error::InvalidArgument(
                "overlapping native environment override fields",
            ));
        }
        previous = Some(path);
    }
    for (path, value) in changes {
        let mut target = &mut *root;
        for component in &path[..path.len() - 1] {
            if target.is_null() {
                *target = Value::Object(Default::default());
            }
            target = target
                .as_object_mut()
                .ok_or(Error::InvalidArgument(
                    "native override descends through a non-object field",
                ))?
                .entry(component)
                .or_insert(Value::Null);
        }
        if target.is_null() {
            *target = Value::Object(Default::default());
        }
        target
            .as_object_mut()
            .ok_or(Error::InvalidArgument(
                "native override parent is not an object",
            ))?
            .insert(path.last().unwrap().clone(), value);
    }
    if serde_json::to_vec(root)
        .map_err(|_| Error::InvalidArgument("invalid merged native configuration"))?
        .len()
        > MAX_BYTES
    {
        return Err(Error::InvalidArgument(
            "merged native configuration exceeds256KiB",
        ));
    }
    Ok(())
}
fn validate_fields(value: &Value, path: &mut Vec<String>) -> Result<()> {
    if path.as_slice() == ["s3", "buckets"] {
        return Ok(());
    }
    if !path.is_empty() && kind(path) != Some(Kind::Object) {
        return Ok(());
    }
    if let Some(fields) = value.as_object() {
        for (key, value) in fields {
            path.push(key.clone());
            if kind(path).is_none() {
                return Err(Error::InvalidArgument(
                    "unknown native source configuration field",
                ));
            }
            validate_fields(value, path)?;
            path.pop();
        }
    }
    Ok(())
}
