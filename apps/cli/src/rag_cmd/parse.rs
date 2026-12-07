//! Argument parsing and policy ID validation for `gamja rag ...`.

use crate::{ArgCursor, output::OutputFormat, text};
use contracts::auto_rag::{
    CreateAutoRagPolicyReq, DEFAULT_CHUNK_TOKENS, DEFAULT_MAX_BYTES, DEFAULT_OVERLAP,
    EmbedEndpointConfig, validate_policy_id,
};
use model::{Error, Result};
use std::ffi::OsString;

const DEFAULT_EMBED_DIMS: usize = 1536;

pub const RAG_USAGE: &str = "Usage:
  gamja rag create --id <id> --bucket <bucket> --table <table> [--prefix <pfx>] [--chunk-tokens 512] [--overlap 64] [--embed-url <url> --embed-model <model> [--embed-dims 1536] [--embed-key <key>] [--allow-local-loopback]] [--no-bm25] [--max-object-bytes <n>] [--disabled] [--json]
  gamja rag list [--bucket <bucket>] [--json]
  gamja rag status <id> [--json]
  gamja rag delete <id> [--json]

Target Flags (Cluster mTLS):
  --controller <https://host:7443> --pki-dir <dir>   Discover cluster agents via controller mTLS
  --agent <host:port> --tls-dir <dir>                Connect directly to an agent :7000 over mTLS";

pub(super) enum RagAction {
    Create(Box<CreateAutoRagPolicyReq>),
    List { bucket: Option<String> },
    Status { policy_id: String },
    Delete { policy_id: String },
}

pub(super) struct ParsedRagCommand {
    pub(super) format: OutputFormat,
    pub(super) action: RagAction,
}

pub(super) fn parse_args(
    args: &[OsString],
    format: OutputFormat,
) -> Result<Option<ParsedRagCommand>> {
    let mut sub_os: Option<&OsString> = None;
    let mut rest: Vec<OsString> = Vec::with_capacity(args.len());
    let mut top_json = false;
    for arg in args {
        let s = text(arg)?;
        if sub_os.is_none() && (s == "--help" || s == "-h" || s == "help") {
            println!("{RAG_USAGE}");
            return Ok(None);
        }
        if sub_os.is_none() && s == "--json" {
            top_json = true;
            continue;
        }
        if sub_os.is_none() && !s.starts_with('-') {
            sub_os = Some(arg);
        } else {
            rest.push(arg.clone());
        }
    }
    let Some(sub) = sub_os else {
        println!("{RAG_USAGE}");
        return Ok(None);
    };
    let sub_str = text(sub)?;
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{RAG_USAGE}");
        return Ok(None);
    }
    let effective_fmt = if top_json { OutputFormat::Json } else { format };
    let cmd = match sub_str {
        "create" => parse_create(&rest, effective_fmt)?,
        "list" => parse_list(&rest, effective_fmt)?,
        "status" => parse_id_command(&rest, effective_fmt, true)?,
        "delete" => parse_id_command(&rest, effective_fmt, false)?,
        _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
    };
    Ok(Some(cmd))
}

fn effective_format(json_flag: bool, default_fmt: OutputFormat) -> OutputFormat {
    if json_flag {
        OutputFormat::Json
    } else {
        default_fmt
    }
}

fn parse_create(args: &[OsString], format: OutputFormat) -> Result<ParsedRagCommand> {
    let mut json_flag = false;
    let mut id_raw: Option<String> = None;
    let mut bucket_raw: Option<String> = None;
    let mut table_raw: Option<String> = None;
    let mut prefix_filter = String::new();
    let mut chunk_tokens = DEFAULT_CHUNK_TOKENS;
    let mut chunk_overlap = DEFAULT_OVERLAP;
    let mut embed_url: Option<String> = None;
    let mut embed_model: Option<String> = None;
    let mut embed_dims = DEFAULT_EMBED_DIMS;
    let mut embed_key: Option<String> = None;
    let mut allow_local_loopback = false;
    let mut sparse_bm25 = true;
    let mut max_object_bytes = DEFAULT_MAX_BYTES;
    let mut enabled = true;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--id" => id_raw = Some(cursor.next_string("--id requires a policy id")?),
            "--bucket" => bucket_raw = Some(cursor.next_string("--bucket requires a bucket name")?),
            "--table" => table_raw = Some(cursor.next_string("--table requires a table name")?),
            "--prefix" => {
                prefix_filter = cursor.next_string("--prefix requires an object prefix")?;
            }
            "--chunk-tokens" => {
                chunk_tokens = cursor.next_num("--chunk-tokens requires a token count")?;
            }
            "--overlap" => {
                chunk_overlap = cursor.next_num("--overlap requires a token overlap count")?;
            }
            "--embed-url" => {
                embed_url = Some(cursor.next_string("--embed-url requires an endpoint URL")?);
            }
            "--embed-model" => {
                embed_model = Some(cursor.next_string("--embed-model requires a model name")?);
            }
            "--embed-dims" => {
                embed_dims = cursor.next_num("--embed-dims requires vector dimensions")?;
            }
            "--embed-key" => {
                embed_key = Some(cursor.next_string("--embed-key requires an API key")?);
            }
            "--allow-local-loopback" => allow_local_loopback = true,
            "--no-bm25" => sparse_bm25 = false,
            "--max-object-bytes" => {
                max_object_bytes = cursor.next_num("--max-object-bytes requires a byte size")?;
            }
            "--disabled" => enabled = false,
            other if !other.starts_with('-') && id_raw.is_none() => {
                id_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
        }
    }

    let policy_id = id_raw.ok_or(Error::InvalidArgument(
        "rag create requires --id <id>".into(),
    ))?;
    let source_bucket = bucket_raw.ok_or(Error::InvalidArgument(
        "rag create requires --bucket <bucket>".into(),
    ))?;
    let target_table = table_raw.ok_or(Error::InvalidArgument(
        "rag create requires --table <table>".into(),
    ))?;

    let dense_embed = match (embed_url, embed_model) {
        (Some(url), Some(model)) => Some(EmbedEndpointConfig {
            endpoint_url: url,
            model,
            api_key: embed_key.map(contracts::SecretString::new),
            dimensions: embed_dims,
            allow_local_loopback,
        }),
        (Some(_), None) => {
            return Err(Error::InvalidArgument(
                "rag create with --embed-url requires --embed-model <model>".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(Error::InvalidArgument(
                "rag create with --embed-model requires --embed-url <url>".into(),
            ));
        }
        (None, None) => None,
    };

    let req = CreateAutoRagPolicyReq {
        policy_id,
        source_bucket,
        prefix_filter,
        target_table,
        vector_index_name: None,
        sparse_index_name: None,
        chunk_tokens,
        chunk_overlap,
        sparse_bm25,
        dense_embed,
        max_object_bytes,
        enabled,
    };
    req.validate()?;

    Ok(ParsedRagCommand {
        format: effective_format(json_flag, format),
        action: RagAction::Create(Box::new(req)),
    })
}

fn parse_list(args: &[OsString], format: OutputFormat) -> Result<ParsedRagCommand> {
    let mut json_flag = false;
    let mut bucket: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--bucket" => bucket = Some(cursor.next_string("--bucket requires a bucket name")?),
            _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
        }
    }

    Ok(ParsedRagCommand {
        format: effective_format(json_flag, format),
        action: RagAction::List { bucket },
    })
}

fn parse_id_command(
    args: &[OsString],
    format: OutputFormat,
    is_status: bool,
) -> Result<ParsedRagCommand> {
    let mut json_flag = false;
    let mut id_raw: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--id" => id_raw = Some(cursor.next_string("--id requires a policy id")?),
            other if !other.starts_with('-') && id_raw.is_none() => {
                id_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(RAG_USAGE.into())),
        }
    }

    let missing_err = if is_status {
        "rag status requires <id>"
    } else {
        "rag delete requires <id>"
    };
    let policy_id = id_raw.ok_or(Error::InvalidArgument(missing_err.into()))?;
    validate_policy_id(&policy_id)?;

    let action = if is_status {
        RagAction::Status { policy_id }
    } else {
        RagAction::Delete { policy_id }
    };
    Ok(ParsedRagCommand {
        format: effective_format(json_flag, format),
        action,
    })
}
