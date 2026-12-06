//! `gamja authz` CLI subcommands (`apply` and `explain` only — role-only IAM model).

mod yaml;

use crate::{
    ArgCursor,
    http_client::{ConsoleSession, console_login, http_post_json, http_request, origin_of},
    output::{OutputFormat, env_non_empty},
    remote::ConnectionFlags,
};
use contracts::{secret::REDACTED, validation::MAX_CONFIG_BYTES};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, ffi::OsString, fmt, path::PathBuf, time::Duration};

const AUTHZ_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Deserialize)]
#[serde(untagged)]
enum PolicyDocInput {
    JsonStr(String),
    JsonObj(Value),
}

impl PolicyDocInput {
    fn to_json_string(&self) -> Result<String> {
        match self {
            Self::JsonStr(s) => Ok(s.clone()),
            Self::JsonObj(v) => serde_json::to_string(v).map_err(Error::backend),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    #[serde(default)]
    namespaces: Vec<ManifestNamespace>,
    #[serde(default)]
    policies: Vec<ManifestPolicy>,
    #[serde(default)]
    roles: Vec<ManifestRole>,
    #[serde(default)]
    resource_policies: Vec<ManifestResourcePolicy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestNamespace {
    namespace: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, alias = "boundary_policy")]
    boundary_policy_json: Option<PolicyDocInput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestPolicy {
    namespace: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(alias = "policy", alias = "document")]
    policy_json: PolicyDocInput,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestRole {
    namespace: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(alias = "trust_policy")]
    trust_policy_json: PolicyDocInput,
    #[serde(default)]
    attached_policies: Vec<String>,
    #[serde(default, alias = "inline_policy")]
    inline_policy_json: Option<PolicyDocInput>,
    #[serde(default)]
    permission_boundary: Option<String>,
    #[serde(default = "default_session_secs")]
    max_session_secs: u64,
    #[serde(default)]
    allow_console_admin: bool,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestResourcePolicy {
    bucket: String,
    #[serde(default = "default_root")]
    authoring_namespace: String,
    #[serde(alias = "policy", alias = "document")]
    policy_json: PolicyDocInput,
}

fn default_session_secs() -> u64 {
    3_600
}

fn default_true() -> bool {
    true
}

fn default_root() -> String {
    "root".to_owned()
}

struct AuthClient {
    origin: String,
    session: ConsoleSession,
}

impl fmt::Debug for AuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthClient")
            .field("origin", &self.origin)
            .field("cookie", &self.session.cookie.as_ref().map(|_| REDACTED))
            .field("csrf", &self.session.csrf_token.as_ref().map(|_| REDACTED))
            .finish()
    }
}

struct AuthOpts {
    username: String,
    password: Option<String>,
    password_env: Option<String>,
    password_file: Option<PathBuf>,
    cookie: Option<String>,
    csrf: Option<String>,
}

impl Default for AuthOpts {
    fn default() -> Self {
        Self {
            username: "admin".to_owned(),
            password: None,
            password_env: None,
            password_file: None,
            cookie: None,
            csrf: None,
        }
    }
}

/// Dispatch `gamja authz <apply|explain>`.
pub fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub, rest @ ..] = args else {
        return Err(Error::InvalidArgument(
            "usage: gamja authz <apply -f <file> [--validate] [--dry-run] | explain --action <act> --resource <arn> [--role <role_arn>]>".into(),
        ));
    };
    let Some(sub_str) = sub.to_str() else {
        return Err(Error::InvalidArgument("subcommand must be UTF-8".into()));
    };
    match sub_str {
        "apply" => run_apply(conn, rest, format),
        "explain" => run_explain(conn, rest, format),
        _ => Err(Error::InvalidArgument(
            "unknown authz subcommand; expected `apply` or `explain`".into(),
        )),
    }
}

fn parse_auth_flag(flag: &str, cursor: &mut ArgCursor<'_>, auth: &mut AuthOpts) -> Result<bool> {
    match flag {
        "--username" => auth.username = cursor.next_string("--username requires a value")?,
        "--password" => auth.password = Some(cursor.next_string("--password requires a value")?),
        "--password-env" => {
            auth.password_env =
                Some(cursor.next_string("--password-env requires a variable name")?);
        }
        "--password-file" => {
            auth.password_file = Some(cursor.next_path("--password-file requires a path")?);
        }
        "--cookie" => auth.cookie = Some(cursor.next_string("--cookie requires a session cookie")?),
        "--csrf" => auth.csrf = Some(cursor.next_string("--csrf requires a CSRF token")?),
        _ => return Ok(false),
    }
    Ok(true)
}

fn resolve_client(conn: &ConnectionFlags, auth: &AuthOpts) -> Result<AuthClient> {
    let raw_url = conn
        .console_url
        .as_deref()
        .map(str::to_owned)
        .or_else(|| env_non_empty("GAMJA_CONSOLE"))
        .ok_or_else(|| {
            Error::InvalidArgument("set --console <url> or GAMJA_CONSOLE for gamja authz".into())
        })?;
    let origin = origin_of(&raw_url)?;

    let cookie = auth
        .cookie
        .clone()
        .or_else(|| env_non_empty("GAMJA_AUTHZ_COOKIE"));
    let csrf = auth
        .csrf
        .clone()
        .or_else(|| env_non_empty("GAMJA_AUTHZ_CSRF"));
    if let (Some(c), Some(t)) = (cookie, csrf) {
        return Ok(AuthClient {
            origin,
            session: ConsoleSession {
                cookie: Some(c),
                csrf_token: Some(t),
            },
        });
    }

    let pw = if let Some(p) = &auth.password {
        p.clone()
    } else if let Some(env_name) = &auth.password_env {
        std::env::var(env_name)
            .map_err(|_| Error::InvalidArgument("password env var missing".into()))?
    } else if let Some(path) = &auth.password_file {
        model::fs::read_text(path, 4096)?.trim().to_owned()
    } else if let Some(env_pw) = env_non_empty("GAMJA_CONSOLE_PASSWORD") {
        env_pw
    } else {
        return Err(Error::InvalidArgument(
            "provide --cookie/--csrf or --password/--password-env/--password-file".into(),
        ));
    };

    let session = console_login(&origin, &auth.username, &pw, AUTHZ_HTTP_TIMEOUT)?;
    Ok(AuthClient { origin, session })
}

#[derive(Serialize)]
struct ApplySummary {
    namespaces_applied: usize,
    policies_applied: usize,
    roles_applied: usize,
    resource_policies_applied: usize,
    dry_run: bool,
    warnings: Vec<Value>,
}

fn run_apply(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut file_path: Option<PathBuf> = None;
    let mut validate = false;
    let mut dry_run = false;
    let mut auth = AuthOpts::default();
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if parse_auth_flag(flag, &mut cursor, &mut auth)? {
            continue;
        }
        match flag {
            "-f" | "--file" => file_path = Some(cursor.next_path("-f/--file requires a path")?),
            "--validate" => validate = true,
            "--dry-run" => dry_run = true,
            _ => return Err(Error::InvalidArgument("unknown authz apply flag".into())),
        }
    }
    let path = file_path
        .ok_or_else(|| Error::InvalidArgument("missing required `-f <manifest>`".into()))?;
    let raw = model::fs::read_text(&path, MAX_CONFIG_BYTES)?;
    let val = yaml::parse_json_or_yaml(&raw)?;
    let manifest: ManifestFile = serde_json::from_value(val)
        .map_err(|e| Error::invalid_input("invalid authz manifest", e))?;

    let client = resolve_client(conn, &auth)?;
    let mut query_parts = Vec::new();
    if validate {
        query_parts.push("validate=true");
    }
    if dry_run {
        query_parts.push("dry_run=true");
    }
    let suffix = if query_parts.is_empty() {
        String::new()
    } else {
        format!("?{}", query_parts.join("&"))
    };

    let mut warnings = Vec::new();
    for ns in &manifest.namespaces {
        let payload = serde_json::json!({
            "display_name": ns.display_name,
            "description": ns.description,
            "boundary_policy_json": ns.boundary_policy_json.as_ref().map(PolicyDocInput::to_json_string).transpose()?,
        });
        let reply = put_json(
            &client,
            &format!("/auth/v1/authz/namespaces/{}{suffix}", ns.namespace),
            &payload,
        )?;
        collect_warnings(&reply, &mut warnings);
    }
    for pol in &manifest.policies {
        let payload = serde_json::json!({
            "description": pol.description,
            "policy_json": pol.policy_json.to_json_string()?,
        });
        let reply = put_json(
            &client,
            &format!(
                "/auth/v1/authz/policies/{}/{}{suffix}",
                pol.namespace, pol.name
            ),
            &payload,
        )?;
        collect_warnings(&reply, &mut warnings);
    }
    for role in &manifest.roles {
        let payload = serde_json::json!({
            "description": role.description,
            "trust_policy_json": role.trust_policy_json.to_json_string()?,
            "attached_policies": role.attached_policies,
            "inline_policy_json": role.inline_policy_json.as_ref().map(PolicyDocInput::to_json_string).transpose()?,
            "permission_boundary": role.permission_boundary,
            "max_session_secs": role.max_session_secs,
            "allow_console_admin": role.allow_console_admin,
            "enabled": role.enabled,
        });
        let reply = put_json(
            &client,
            &format!(
                "/auth/v1/authz/roles/{}/{}{suffix}",
                role.namespace, role.name
            ),
            &payload,
        )?;
        collect_warnings(&reply, &mut warnings);
    }
    for rp in &manifest.resource_policies {
        let payload = serde_json::json!({
            "authoring_namespace": rp.authoring_namespace,
            "policy_json": rp.policy_json.to_json_string()?,
        });
        let reply = put_json(
            &client,
            &format!("/auth/v1/authz/resource-policies/s3/{}{suffix}", rp.bucket),
            &payload,
        )?;
        collect_warnings(&reply, &mut warnings);
    }

    format.present(&ApplySummary {
        namespaces_applied: manifest.namespaces.len(),
        policies_applied: manifest.policies.len(),
        roles_applied: manifest.roles.len(),
        resource_policies_applied: manifest.resource_policies.len(),
        dry_run,
        warnings,
    })
}

fn collect_warnings(reply: &Value, warnings: &mut Vec<Value>) {
    if let Some(arr) = reply.get("warnings").and_then(Value::as_array) {
        warnings.extend(arr.iter().cloned());
    }
}

fn run_explain(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut role_arn: Option<String> = None;
    let mut principal_arn: Option<String> = None;
    let mut session_name: Option<String> = None;
    let mut action: Option<String> = None;
    let mut resource: Option<String> = None;
    let mut source_ip: Option<std::net::IpAddr> = None;
    let mut secure_transport: Option<bool> = None;
    let mut tags = BTreeMap::new();
    let mut claims: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut auth = AuthOpts::default();
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if parse_auth_flag(flag, &mut cursor, &mut auth)? {
            continue;
        }
        match flag {
            "--role" | "--role-arn" => {
                role_arn = Some(cursor.next_string("--role requires an ARN")?);
            }
            "--principal" | "--principal-arn" => {
                principal_arn = Some(cursor.next_string("--principal requires an ARN")?);
            }
            "--session-name" => {
                session_name = Some(cursor.next_string("--session-name requires a value")?);
            }
            "--action" => action = Some(cursor.next_string("--action requires an IAM action")?),
            "--resource" => resource = Some(cursor.next_string("--resource requires an ARN")?),
            "--source-ip" => {
                source_ip = Some(cursor.next_parsed("--source-ip requires an IP", |s| {
                    s.parse()
                        .map_err(|e| Error::invalid_input("invalid --source-ip", e))
                })?);
            }
            "--secure-transport" => {
                secure_transport = Some(cursor.next_parsed(
                    "--secure-transport requires true|false",
                    |s| {
                        s.parse::<bool>()
                            .map_err(|e| Error::invalid_input("invalid --secure-transport bool", e))
                    },
                )?);
            }
            "--tag" => {
                let kv = cursor.next_string("--tag requires key=value")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| Error::InvalidArgument("--tag expects key=value".into()))?;
                tags.insert(k.to_owned(), v.to_owned());
            }
            "--claim" => {
                let kv = cursor.next_string("--claim requires key=value")?;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| Error::InvalidArgument("--claim expects key=value".into()))?;
                claims.entry(k.to_owned()).or_default().push(v.to_owned());
            }
            _ => return Err(Error::InvalidArgument("unknown authz explain flag".into())),
        }
    }
    let action = action.ok_or_else(|| Error::InvalidArgument("missing --action".into()))?;
    let resource = resource.ok_or_else(|| Error::InvalidArgument("missing --resource".into()))?;

    let client = resolve_client(conn, &auth)?;
    let payload = serde_json::json!({
        "role_arn": role_arn,
        "principal_arn": principal_arn,
        "session_name": session_name,
        "action": action,
        "resource": resource,
        "source_ip": source_ip,
        "secure_transport": secure_transport,
        "tags": tags,
        "claims": claims,
    });
    let url = format!("{}/auth/v1/authz/explain", client.origin);
    let mut headers: Vec<(&str, &str)> = vec![("Origin", &client.origin)];
    if let Some(c) = &client.session.cookie {
        headers.push(("Cookie", c));
    }
    if let Some(t) = &client.session.csrf_token {
        headers.push(("X-CSRF-Token", t));
    }
    let resp = http_post_json(&url, &headers, &payload, AUTHZ_HTTP_TIMEOUT)?;
    let val = parse_http_reply(resp.status, &resp.body)?;
    format.present(&val)
}

fn put_json<T: Serialize>(client: &AuthClient, path_and_query: &str, payload: &T) -> Result<Value> {
    let url = format!("{}{path_and_query}", client.origin);
    let bytes = serde_json::to_vec(payload).map_err(Error::backend)?;
    let mut headers: Vec<(&str, &str)> = vec![
        ("Content-Type", "application/json"),
        ("Origin", &client.origin),
    ];
    if let Some(c) = &client.session.cookie {
        headers.push(("Cookie", c));
    }
    if let Some(t) = &client.session.csrf_token {
        headers.push(("X-CSRF-Token", t));
    }
    let resp = http_request("PUT", &url, &headers, &bytes, AUTHZ_HTTP_TIMEOUT)?;
    parse_http_reply(resp.status, &resp.body)
}

fn parse_http_reply(status: u16, body: &[u8]) -> Result<Value> {
    match status {
        200..=299 => serde_json::from_slice(body)
            .map_err(|_| Error::Corruption("invalid authz HTTP JSON response".into())),
        401 | 403 => Err(Error::Unauthorized),
        404 => Err(Error::NotFound),
        409 => Err(Error::Conflict(
            String::from_utf8_lossy(body).into_owned().into(),
        )),
        400 => Err(Error::InvalidArgument(
            String::from_utf8_lossy(body).into_owned().into(),
        )),
        _ => Err(Error::backend_message(format!(
            "authz server returned HTTP {status}: {}",
            String::from_utf8_lossy(body)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsupported_legacy_migration_subcommands() {
        let conn = ConnectionFlags::default();
        for bad in ["migrate-rbac", "migrate-mappings", "groups"] {
            let err = run(&conn, &[OsString::from(bad)], OutputFormat::Json).unwrap_err();
            assert!(matches!(err, Error::InvalidArgument(_)), "{bad}: {err:?}");
        }
    }

    #[test]
    fn parses_yaml_and_json_manifests_cleanly() -> Result<()> {
        let yaml_raw = r#"
namespaces:
  - namespace: analytics
    display_name: Analytics
policies:
  - namespace: analytics
    name: read-data
    policy_json:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Action: "s3:GetObject"
          Resource: "arn:aws:s3:::data/*"
roles:
  - namespace: analytics
    name: runner
    max_session_secs: 600
    trust_policy_json:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal: "*"
          Action: "sts:AssumeRoleWithWebIdentity"
    attached_policies:
      - analytics/read-data
"#;
        let parsed: ManifestFile = serde_json::from_value(yaml::parse_json_or_yaml(yaml_raw)?)
            .map_err(|e| Error::invalid_input("manifest parse", e))?;
        assert_eq!(parsed.namespaces.len(), 1);
        assert_eq!(parsed.policies.len(), 1);
        assert_eq!(parsed.roles.len(), 1);
        assert_eq!(parsed.roles[0].max_session_secs, 600);
        Ok(())
    }

    #[test]
    fn cli_apply_and_explain_send_expected_http_requests() -> Result<()> {
        use parking_lot::Mutex;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Arc;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_srv = Arc::clone(&seen);

        // Expect 4 requests: PUT namespace, PUT policy, PUT role, POST explain.
        let srv = std::thread::spawn(move || {
            for _ in 0..4 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0_u8; 8192];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req_head = String::from_utf8_lossy(&buf[..n])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_owned();
                    seen_srv.lock().push(req_head);
                    let body = br#"{"decision":"allow","warnings":[]}"#;
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(reply.as_bytes());
                    let _ = stream.write_all(body);
                }
            }
        });

        let tmp = tempfile::NamedTempFile::new()?;
        model::fs::atomic_write(
            tmp.path(),
            br#"
namespaces:
  - namespace: app
policies:
  - namespace: app
    name: ro
    policy:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Action: "s3:GetObject"
          Resource: "arn:aws:s3:::app/*"
roles:
  - namespace: app
    name: runner
    trust_policy:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal: "*"
          Action: "sts:AssumeRoleWithWebIdentity"
    attached_policies:
      - ro
"#,
            None,
        )?;

        let conn = ConnectionFlags {
            console_url: Some(format!("http://{addr}")),
            ..Default::default()
        };
        run(
            &conn,
            &[
                OsString::from("apply"),
                OsString::from("-f"),
                tmp.path().as_os_str().to_os_string(),
                OsString::from("--validate"),
                OsString::from("--cookie"),
                OsString::from("gamja_session=test"),
                OsString::from("--csrf"),
                OsString::from("csrf-1"),
            ],
            OutputFormat::Json,
        )?;
        run(
            &conn,
            &[
                OsString::from("explain"),
                OsString::from("--role"),
                OsString::from("arn:gamja:iam::app:role/runner"),
                OsString::from("--action"),
                OsString::from("s3:GetObject"),
                OsString::from("--resource"),
                OsString::from("arn:aws:s3:::app/k"),
                OsString::from("--cookie"),
                OsString::from("gamja_session=test"),
                OsString::from("--csrf"),
                OsString::from("csrf-1"),
            ],
            OutputFormat::Json,
        )?;
        srv.join().expect("server thread");

        let recorded = seen.lock();
        assert_eq!(recorded.len(), 4);
        assert!(recorded[0].starts_with("PUT /auth/v1/authz/namespaces/app?validate=true"));
        assert!(recorded[1].starts_with("PUT /auth/v1/authz/policies/app/ro?validate=true"));
        assert!(recorded[2].starts_with("PUT /auth/v1/authz/roles/app/runner?validate=true"));
        assert!(recorded[3].starts_with("POST /auth/v1/authz/explain"));
        Ok(())
    }
}
