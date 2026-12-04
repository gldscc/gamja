//! COW Branch & Time-Travel CLI subcommands: `gamja branch {create, list, diff, merge, delete}`.

pub(crate) mod http;

use self::http::{BackendFlags, BranchBackend, console_get, console_post, encode_query_component};
use crate::{ArgCursor, output::OutputFormat, remote::ConnectionFlags, text};
use contracts::branch::{
    AsOfPoint, BranchId, BranchScope, CreateBranchReq, DeleteBranchReq, DiffBranchReq,
    MergeBranchReq, MergeStrategy,
};
use model::{Error, Result};
use serde_json::json;
use std::ffi::OsString;

pub const BRANCH_USAGE: &str = "Usage:
  gamja branch create <branch-id> --scope <bucket|table|volume|namespace>:<target> [--parent <branch>] [--as-of <latest|gen:<n>|ts:<ms>|<ms>>] [--json]
  gamja branch list [--scope <bucket|table|volume|namespace>:<target>] [--json]
  gamja branch diff --source <branch> [--target <branch>] [--prefix-hex <hex>] [--limit <n>] [--json]
  gamja branch merge --source <branch> [--target <branch>] [--strategy fast-forward|source-wins|fail-on-conflict] [--json]
  gamja branch delete <branch-id> [--json]

Target Flags (either Console HTTP or Local Offline Store):
  --console <http://host:8080>   Use gamja-console HTTP API (or GAMJA_CONSOLE)
  --user-space                   Use /console/api/user/branches instead of /console/api/admin/branches
  --username <u> --password <p>  Console session credentials (or GAMJA_CONSOLE_USER / GAMJA_CONSOLE_PASSWORD)
  --cookie <val> --csrf <tok>    Existing Console session cookie & CSRF token
  --config <storage.toml>        Operate directly on local pool::BranchStore devices
  --image <pool.img>             Operate directly on a single local volume image";

pub fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut sub_os: Option<&OsString> = None;
    let mut rest: Vec<OsString> = Vec::with_capacity(args.len());
    let mut top_json = false;
    for arg in args {
        let s = text(arg)?;
        if sub_os.is_none() && (s == "--help" || s == "-h" || s == "help") {
            println!("{BRANCH_USAGE}");
            return Ok(());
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
        println!("{BRANCH_USAGE}");
        return Ok(());
    };
    let sub_str = text(sub)?;
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{BRANCH_USAGE}");
        return Ok(());
    }
    let effective_fmt = if top_json { OutputFormat::Json } else { format };
    match sub_str {
        "create" => cmd_create(conn, &rest, effective_fmt),
        "list" => cmd_list(conn, &rest, effective_fmt),
        "diff" => cmd_diff(conn, &rest, effective_fmt),
        "merge" => cmd_merge(conn, &rest, effective_fmt),
        "delete" => cmd_delete(conn, &rest, effective_fmt),
        _ => Err(Error::InvalidArgument(BRANCH_USAGE.into())),
    }
}

fn cmd_create(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut branch_id: Option<String> = None;
    let mut parent_branch: Option<String> = None;
    let mut scope_raw: Option<String> = None;
    let mut as_of_raw: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--scope" => scope_raw = Some(cursor.next_string("--scope requires <kind>:<target>")?),
            "--parent" => {
                parent_branch = Some(cursor.next_string("--parent requires a branch id")?)
            }
            "--as-of" => {
                as_of_raw =
                    Some(cursor.next_string("--as-of requires latest|gen:<n>|ts:<ms>|<ms>")?)
            }
            other if !other.starts_with('-') && branch_id.is_none() => {
                branch_id = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(BRANCH_USAGE.into())),
        }
    }
    let branch_id = BranchId::parse(branch_id.ok_or(Error::InvalidArgument(
        "branch create requires <branch-id>".into(),
    ))?)?;
    let scope = parse_scope(scope_raw.as_deref().ok_or(Error::InvalidArgument(
        "branch create requires --scope <kind>:<target>".into(),
    ))?)?;
    let parent_branch = parent_branch.map(BranchId::parse).transpose()?;
    let as_of = as_of_raw.as_deref().map(parse_as_of).transpose()?;
    let req = CreateBranchReq {
        branch_id,
        parent_branch,
        scope,
        as_of,
    };
    req.validate()?;

    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match bf.open_backend()? {
        BranchBackend::Local(store) => out_fmt.present(&store.create_branch(&req)?),
        BranchBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        } => {
            let val = console_post(&origin, prefix, cookie.as_deref(), csrf.as_deref(), &req)?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_list(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut scope_raw: Option<String> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--scope" => scope_raw = Some(cursor.next_string("--scope requires <kind>:<target>")?),
            _ => return Err(Error::InvalidArgument(BRANCH_USAGE.into())),
        }
    }
    let scope = scope_raw.as_deref().map(parse_scope).transpose()?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match bf.open_backend()? {
        BranchBackend::Local(store) => {
            let list = store.list_branches(scope.as_ref())?;
            out_fmt.present(&json!({ "branches": list }))
        }
        BranchBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        } => {
            let path = match &scope {
                Some(s) => format!(
                    "{prefix}?kind={}&target={}",
                    s.kind_str(),
                    encode_query_component(s.target())
                ),
                None => prefix.to_owned(),
            };
            let val = console_get(&origin, &path, cookie.as_deref(), csrf.as_deref())?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_diff(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut source: Option<String> = None;
    let mut target: Option<String> = None;
    let mut prefix_hex: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--source" => source = Some(cursor.next_string("--source requires branch id")?),
            "--target" => target = Some(cursor.next_string("--target requires branch id")?),
            "--prefix-hex" => prefix_hex = Some(cursor.next_string("--prefix-hex requires hex")?),
            "--limit" => limit = Some(cursor.next_num("--limit requires count")?),
            other if !other.starts_with('-') => {
                if source.is_none() {
                    source = Some(other.to_owned());
                } else if target.is_none() {
                    target = Some(other.to_owned());
                } else {
                    return Err(Error::InvalidArgument(BRANCH_USAGE.into()));
                }
            }
            _ => return Err(Error::InvalidArgument(BRANCH_USAGE.into())),
        }
    }
    let req = DiffBranchReq {
        source_branch: BranchId::parse(source.ok_or(Error::InvalidArgument(
            "branch diff requires --source <branch>".into(),
        ))?)?,
        target_branch: match target {
            Some(t) => BranchId::parse(t)?,
            None => BranchId::main(),
        },
        prefix_hex,
        limit,
    };
    req.validate()?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match bf.open_backend()? {
        BranchBackend::Local(store) => {
            let entries = store.diff_branches(&req)?;
            out_fmt.present(&json!({
                "source_branch": req.source_branch,
                "target_branch": req.target_branch,
                "entries": entries,
            }))
        }
        BranchBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        } => {
            let val = console_post(
                &origin,
                &format!("{prefix}/diff"),
                cookie.as_deref(),
                csrf.as_deref(),
                &req,
            )?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_merge(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut source: Option<String> = None;
    let mut target: Option<String> = None;
    let mut strategy = MergeStrategy::FailOnConflict;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--source" => source = Some(cursor.next_string("--source requires branch id")?),
            "--target" => target = Some(cursor.next_string("--target requires branch id")?),
            "--strategy" => {
                strategy = cursor.next_parsed(
                    "--strategy requires fast-forward|source-wins|fail-on-conflict",
                    parse_strategy,
                )?;
            }
            other if !other.starts_with('-') => {
                if source.is_none() {
                    source = Some(other.to_owned());
                } else if target.is_none() {
                    target = Some(other.to_owned());
                } else {
                    return Err(Error::InvalidArgument(BRANCH_USAGE.into()));
                }
            }
            _ => return Err(Error::InvalidArgument(BRANCH_USAGE.into())),
        }
    }
    let req = MergeBranchReq {
        source_branch: BranchId::parse(source.ok_or(Error::InvalidArgument(
            "branch merge requires --source <branch>".into(),
        ))?)?,
        target_branch: match target {
            Some(t) => BranchId::parse(t)?,
            None => BranchId::main(),
        },
        strategy,
    };
    req.validate()?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match bf.open_backend()? {
        BranchBackend::Local(store) => out_fmt.present(&store.merge_branch(&req)?),
        BranchBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        } => {
            let val = console_post(
                &origin,
                &format!("{prefix}/merge"),
                cookie.as_deref(),
                csrf.as_deref(),
                &req,
            )?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_delete(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut branch_id: Option<String> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        if !flag.starts_with('-') && branch_id.is_none() {
            branch_id = Some(flag.to_owned());
        } else {
            return Err(Error::InvalidArgument(BRANCH_USAGE.into()));
        }
    }
    let req = DeleteBranchReq {
        branch_id: BranchId::parse(branch_id.ok_or(Error::InvalidArgument(
            "branch delete requires <branch-id>".into(),
        ))?)?,
    };
    req.validate()?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match bf.open_backend()? {
        BranchBackend::Local(store) => {
            store.delete_branch(&req)?;
            out_fmt.present(&json!({
                "deleted": true,
                "branch_id": req.branch_id,
            }))
        }
        BranchBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        } => {
            let val = console_post(
                &origin,
                &format!("{prefix}/delete"),
                cookie.as_deref(),
                csrf.as_deref(),
                &req,
            )?;
            out_fmt.present(&val)
        }
    }
}

pub fn parse_scope(raw: &str) -> Result<BranchScope> {
    let trimmed = raw.trim();
    let (kind, target) = trimmed.split_once(':').ok_or(Error::InvalidArgument(
        "scope must use <bucket|table|volume|namespace>:<target> format".into(),
    ))?;
    let scope = match kind.trim().to_ascii_lowercase().as_str() {
        "bucket" => BranchScope::Bucket(target.trim().to_owned()),
        "table" => BranchScope::Table(target.trim().to_owned()),
        "volume" => BranchScope::Volume(target.trim().to_owned()),
        "namespace" => BranchScope::Namespace(target.trim().to_owned()),
        _ => {
            return Err(Error::InvalidArgument(
                "scope kind must be bucket, table, volume, or namespace".into(),
            ));
        }
    };
    scope.validate()?;
    Ok(scope)
}

pub fn parse_strategy(raw: &str) -> Result<MergeStrategy> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fast-forward" | "fast_forward" => Ok(MergeStrategy::FastForward),
        "source-wins" | "source_wins" => Ok(MergeStrategy::SourceWins),
        "fail-on-conflict" | "fail_on_conflict" => Ok(MergeStrategy::FailOnConflict),
        _ => Err(Error::InvalidArgument(
            "invalid merge strategy (expected fast-forward, source-wins, or fail-on-conflict)"
                .into(),
        )),
    }
}

pub fn parse_as_of(raw: &str) -> Result<AsOfPoint> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("latest") {
        return Ok(AsOfPoint::Latest);
    }
    if let Some(gen_str) = trimmed.strip_prefix("gen:") {
        let g = gen_str
            .parse::<u64>()
            .map_err(|e| Error::invalid_input("invalid gen:<n> as-of value", e))?;
        return Ok(AsOfPoint::Generation(g));
    }
    let ts_str = trimmed.strip_prefix("ts:").unwrap_or(trimmed);
    let ts = ts_str.parse::<u64>().map_err(|e| {
        Error::invalid_input(
            "invalid as-of value (expected latest, gen:<n>, ts:<ms>, or <ms>)",
            e,
        )
    })?;
    Ok(AsOfPoint::TimestampMs(ts))
}
