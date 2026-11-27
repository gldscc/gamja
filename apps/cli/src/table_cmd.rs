//! Operator `gamja table` subcommands (`list`, `describe`, `split-partition`, `compact-vectors`)
//! over `ControllerClient` (`:7443` mTLS) and `AgentPool` (`:7000` mTLS).

use crate::{
    decode_hex, number,
    output::{OutputFormat, print_output},
    remote::ConnectionFlags,
    text,
};
use contracts::{
    controller::AgentRecord,
    table::{
        AttributeType, CompactVectorsReq, KeyScalar, PartitionDirectoryPort, PartitionId,
        PartitionRange, TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema,
        VectorSearchPort,
    },
};
use model::{Error, Result};
use std::{collections::BTreeSet, ffi::OsString, net::SocketAddr, path::Path};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, ControllerClient, DEFAULT_PKI_DIR,
    DescribeTableReply, DescribeTableRequest, ListTablesRequest, SplitPartitionRequest,
};

const TABLE_USAGE: &str = "usage:
  gamja table list [--limit <n>] [--start-after <table-name>]
  gamja table describe <table>
  gamja table split-partition <table> <partition-id> [--split-key <value> | --split-key-hex <hex>] [--expected-epoch <n>]
  gamja table compact-vectors <table> <index> [--partition-id <id>]";

pub fn run(conn: &ConnectionFlags, args: &[OsString]) -> Result<()> {
    run_with_format(conn, args, OutputFormat::Json)
}

pub fn run_with_format(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    match args {
        [sub, rest @ ..] if sub == "list" => cmd_list(conn, rest, format),
        [sub, table_os] if sub == "describe" => cmd_describe(conn, text(table_os)?, format),
        [sub, table_os, pid_os, rest @ ..] if sub == "split-partition" => {
            cmd_split_partition(conn, text(table_os)?, number(pid_os)?, rest, format)
        }
        [sub, table_os, index_os, rest @ ..] if sub == "compact-vectors" => {
            cmd_compact_vectors(conn, text(table_os)?, text(index_os)?, rest, format)
        }
        _ => Err(Error::InvalidArgument(TABLE_USAGE)),
    }
}

fn cmd_list(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    let mut limit: usize = 100;
    let mut exclusive_start_table_name: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--limit" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--limit requires a count (1..=256)"))?;
                limit = number(v)?;
                i += 2;
            }
            "--start-after" => {
                let v = args.get(i + 1).ok_or(Error::InvalidArgument(
                    "--start-after requires a table name",
                ))?;
                let name = text(v)?.to_owned();
                TableName::validate_str(&name)?;
                exclusive_start_table_name = Some(name);
                i += 2;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown table list flag (expected --limit or --start-after)",
                ));
            }
        }
    }
    let req = ListTablesRequest {
        exclusive_start_table_name,
        limit,
    };
    let reply = ctrl.list_tables(&req)?;
    print_output(format, &reply)
}

fn cmd_describe(conn: &ConnectionFlags, table: &str, format: OutputFormat) -> Result<()> {
    if conn.has_controller() {
        let ctrl = conn.connect_controller()?;
        let desc = resolve_controller_table(&ctrl, table)?;
        let metrics = collect_controller_table_metrics(conn, &ctrl, &desc);
        return print_output(
            format,
            &serde_json::json!({
                "schema": desc.schema,
                "directory": desc.directory,
                "metrics": metrics,
            }),
        );
    }
    if conn.has_agent() {
        let pool = build_direct_pool(conn)?;
        let client = pool.table_client()?;
        let schema = resolve_agent_schema(&client, table)?;
        let directory = client.get_directory(schema.id)?;
        let metrics = client.table_metrics(schema.id).ok();
        return print_output(
            format,
            &serde_json::json!({
                "schema": schema,
                "directory": directory,
                "metrics": metrics,
            }),
        );
    }
    Err(Error::InvalidArgument(
        "set GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent)",
    ))
}

fn cmd_split_partition(
    conn: &ConnectionFlags,
    table: &str,
    partition_id: u64,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    let desc = resolve_controller_table(&ctrl, table)?;
    let (split_key_raw, split_key_hex, expected_epoch) = parse_split_flags(args)?;
    let split_key = match (split_key_raw, split_key_hex) {
        (Some(_), Some(_)) => {
            return Err(Error::InvalidArgument(
                "specify at most one of --split-key or --split-key-hex",
            ));
        }
        (Some(raw), None) => Some(encode_split_key_for_schema(&desc.schema, &raw)?),
        (None, Some(hex)) => Some(decode_variable_hex(&hex)?),
        (None, None) => None,
    };
    let req = SplitPartitionRequest {
        table_id: desc.schema.id,
        partition_id: PartitionId(partition_id),
        split_key,
        expected_epoch,
    };
    let reply = ctrl.split_partition(&req)?;
    print_output(format, &reply)
}

fn cmd_compact_vectors(
    conn: &ConnectionFlags,
    table: &str,
    index_name: &str,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let partition_id = parse_compact_flags(args)?;
    if conn.has_controller() {
        let ctrl = conn.connect_controller()?;
        let desc = resolve_controller_table(&ctrl, table)?;
        let req = CompactVectorsReq {
            table_id: desc.schema.id,
            index_name: index_name.to_owned(),
            partition_id,
        };
        let reply = ctrl.compact_table_vectors(&req)?;
        return print_output(format, &reply);
    }
    if conn.has_agent() {
        let pool = build_direct_pool(conn)?;
        let client = pool.table_client()?;
        let schema = resolve_agent_schema(&client, table)?;
        let req = CompactVectorsReq {
            table_id: schema.id,
            index_name: index_name.to_owned(),
            partition_id,
        };
        let reply = client.compact_vectors(&req)?;
        return print_output(format, &reply);
    }
    Err(Error::InvalidArgument(
        "set GAMJA_CONTROLLER (--controller) or GAMJA_AGENT (--agent)",
    ))
}

fn parse_split_flags(args: &[OsString]) -> Result<(Option<String>, Option<String>, Option<u64>)> {
    let mut split_key: Option<String> = None;
    let mut split_key_hex: Option<String> = None;
    let mut expected_epoch: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--split-key" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--split-key requires a value"))?;
                split_key = Some(text(v)?.to_owned());
                i += 2;
            }
            "--split-key-hex" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--split-key-hex requires hex bytes"))?;
                split_key_hex = Some(text(v)?.to_owned());
                i += 2;
            }
            "--expected-epoch" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--expected-epoch requires a number"))?;
                expected_epoch = Some(number(v)?);
                i += 2;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown split-partition flag (expected --split-key, --split-key-hex, or --expected-epoch)",
                ));
            }
        }
    }
    Ok((split_key, split_key_hex, expected_epoch))
}

fn parse_compact_flags(args: &[OsString]) -> Result<Option<PartitionId>> {
    match args {
        [] => Ok(None),
        [flag, pid] if flag == "--partition-id" => {
            let parsed = PartitionId(number(pid)?);
            parsed.validate()?;
            Ok(Some(parsed))
        }
        _ => Err(Error::InvalidArgument(
            "unknown compact-vectors flag (expected --partition-id <id>)",
        )),
    }
}

fn resolve_controller_table(ctrl: &ControllerClient, table: &str) -> Result<DescribeTableReply> {
    if TableName::validate_str(table).is_ok() {
        match ctrl.describe_table(&DescribeTableRequest::by_name(table)) {
            Ok(reply) => return Ok(reply),
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
    }
    if let Ok(raw_id) = table.trim().parse::<u64>()
        && raw_id > 0
    {
        return ctrl.describe_table(&DescribeTableRequest::by_id(TableId(raw_id)));
    }
    TableName::validate_str(table)?;
    Err(Error::NotFound)
}

fn resolve_agent_schema(client: &impl PartitionDirectoryPort, table: &str) -> Result<TableSchema> {
    if let Ok(name) = TableName::parse(table) {
        match client.get_table_schema_by_name(&name) {
            Ok(schema) => return Ok(schema),
            Err(Error::NotFound) => {}
            Err(err) => return Err(err),
        }
    }
    if let Ok(raw_id) = table.trim().parse::<u64>()
        && raw_id > 0
    {
        return client.get_table_schema(TableId(raw_id));
    }
    TableName::validate_str(table)?;
    Err(Error::NotFound)
}

fn encode_split_key_for_schema(schema: &TableSchema, raw: &str) -> Result<Vec<u8>> {
    if let Some(hex) = raw.strip_prefix("hex:") {
        return decode_variable_hex(hex);
    }
    let scalar = match schema.key_schema.partition_key.kind {
        AttributeType::String => KeyScalar::String(raw.to_owned()),
        AttributeType::Number => KeyScalar::Number(raw.to_owned()),
        AttributeType::Binary => KeyScalar::Binary(raw.as_bytes().to_vec()),
    };
    scalar.encode_order_key()
}

fn decode_variable_hex(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim().strip_prefix("0x").unwrap_or(input.trim());
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) || !trimmed.is_ascii() {
        return Err(Error::InvalidArgument(
            "split key hex must be non-empty even-length ASCII hex",
        ));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for pair in trimmed.as_bytes().as_chunks::<2>().0 {
        let chunk_str = std::str::from_utf8(pair)
            .map_err(|_| Error::InvalidArgument("invalid split key hex"))?;
        let byte = decode_hex::<1>(chunk_str, "invalid split key hex")?[0];
        out.push(byte);
    }
    Ok(out)
}

fn build_controller_agent_pool(
    conn: &ConnectionFlags,
    ctrl: &ControllerClient,
) -> Result<AgentPool> {
    let snap = ctrl.cluster_snapshot()?;
    let pki_dir = conn
        .pki_dir
        .as_deref()
        .unwrap_or(Path::new(DEFAULT_PKI_DIR));
    let ca = std::fs::read(pki_dir.join("ca.crt"))?;
    let cert = std::fs::read(pki_dir.join("tls.crt"))?;
    let key = std::fs::read(pki_dir.join("tls.key"))?;
    let cfg = AgentPoolConfig::mtls(&ca, &cert, &key)?;
    let endpoints = endpoints_from_records(&snap.agents);
    if endpoints.is_empty() {
        return Err(Error::NotFound);
    }
    let pool = AgentPool::new(endpoints.clone(), cfg)?;
    pool.replace_topology(snap.revision, endpoints, &snap.replica_groups)?;
    Ok(pool)
}

fn endpoints_from_records(agents: &[AgentRecord]) -> Vec<AgentEndpoint> {
    agents
        .iter()
        .filter_map(|rec| {
            let addr: SocketAddr = rec.rpc_addr.parse().ok()?;
            Some(AgentEndpoint {
                node_id: rec.node_id.clone(),
                replica_id: Some(rec.replica_id),
                address: addr,
                is_primary: true,
                ready: true,
            })
        })
        .collect()
}

fn build_direct_pool(conn: &ConnectionFlags) -> Result<AgentPool> {
    let addr = conn.agent_addr.ok_or(Error::InvalidArgument(
        "direct agent mode requires GAMJA_AGENT or --agent <host:port>",
    ))?;
    let tls_dir = conn.tls_dir.as_deref().or(conn.pki_dir.as_deref());
    let cfg = if let Some(dir) = tls_dir {
        let ca = std::fs::read(dir.join("ca.crt"))?;
        let cert = std::fs::read(dir.join("tls.crt"))?;
        let key = std::fs::read(dir.join("tls.key"))?;
        let mut mtls = AgentPoolConfig::mtls(&ca, &cert, &key)?;
        if let Some(tok) = &conn.token {
            mtls = mtls.with_token(tok.clone());
        }
        mtls
    } else {
        let tok = conn.token.as_deref().ok_or(Error::InvalidArgument(
            "plaintext loopback --agent requires GAMJA_AGENT_TOKEN or --token",
        ))?;
        AgentPoolConfig::loopback(tok)
    };
    AgentPool::direct(AgentEndpoint::direct(addr), cfg)
}

fn collect_controller_table_metrics(
    conn: &ConnectionFlags,
    ctrl: &ControllerClient,
    desc: &DescribeTableReply,
) -> Option<TableMetricsSnapshot> {
    let pool = build_controller_agent_pool(conn, ctrl).ok()?;
    aggregate_group_metrics(&pool, desc.schema.id, &desc.directory.partitions)
}

fn aggregate_group_metrics(
    pool: &AgentPool,
    table_id: TableId,
    partitions: &[PartitionRange],
) -> Option<TableMetricsSnapshot> {
    let mut seen_groups = BTreeSet::new();
    let mut agg: Option<TableMetricsSnapshot> = None;
    for part in partitions {
        if !seen_groups.insert(part.group_id) {
            continue;
        }
        let Ok(client) = pool.table_client_for_group(part.group_id) else {
            continue;
        };
        let Ok(snap) = client.table_metrics(table_id) else {
            continue;
        };
        agg = Some(match agg {
            None => snap,
            Some(mut cur) => {
                cur.item_count = cur.item_count.saturating_add(snap.item_count);
                cur.total_bytes = cur.total_bytes.saturating_add(snap.total_bytes);
                cur.read_ops_total = cur.read_ops_total.saturating_add(snap.read_ops_total);
                cur.write_ops_total = cur.write_ops_total.saturating_add(snap.write_ops_total);
                cur.vector_queries_total = cur
                    .vector_queries_total
                    .saturating_add(snap.vector_queries_total);
                cur.cdc_events_pending = cur
                    .cdc_events_pending
                    .saturating_add(snap.cdc_events_pending);
                cur.captured_at_ms = cur.captured_at_ms.max(snap.captured_at_ms);
                cur
            }
        });
    }
    agg
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::table::{KeyAttribute, KeySchema, ProvisionedThroughput};

    fn sample_schema(kind: AttributeType) -> TableSchema {
        TableSchema {
            id: TableId(1),
            name: "users".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1,
        }
    }

    #[test]
    fn split_key_encoding_respects_schema_and_hex() -> Result<()> {
        let str_schema = sample_schema(AttributeType::String);
        let encoded_str = encode_split_key_for_schema(&str_schema, "pk-500")?;
        assert_eq!(
            encoded_str,
            KeyScalar::String("pk-500".into()).encode_order_key()?
        );

        let num_schema = sample_schema(AttributeType::Number);
        let encoded_num = encode_split_key_for_schema(&num_schema, "42")?;
        assert_eq!(
            encoded_num,
            KeyScalar::Number("42".into()).encode_order_key()?
        );

        assert_eq!(decode_variable_hex("0x10ab")?, vec![0x10, 0xab]);
        assert!(decode_variable_hex("abc").is_err());
        assert!(decode_variable_hex("").is_err());
        Ok(())
    }

    #[test]
    fn split_and_compact_flags_parse_cleanly() -> Result<()> {
        let (sk, sk_hex, epoch) = parse_split_flags(&[
            OsString::from("--split-key"),
            OsString::from("user-50"),
            OsString::from("--expected-epoch"),
            OsString::from("3"),
        ])?;
        assert_eq!(sk.as_deref(), Some("user-50"));
        assert_eq!(sk_hex, None);
        assert_eq!(epoch, Some(3));

        assert_eq!(
            parse_compact_flags(&[OsString::from("--partition-id"), OsString::from("7")])?,
            Some(PartitionId(7))
        );
        assert!(parse_compact_flags(&[OsString::from("--unknown")]).is_err());
        Ok(())
    }
}
