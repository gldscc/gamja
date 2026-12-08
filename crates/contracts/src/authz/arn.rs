//! Dual AWS + Gamja ARN parsing, canonicalization, and section-aware wildcard matching.

use super::quota::validate_namespace;
use model::{Error, Result, pattern::glob_match};

/// AWS-compatible 12-digit root account alias mapped canonically to Gamja `"root"`.
pub const AWS_ROOT_ACCOUNT_ALIAS: &str = "000000000000";

/// Recognized ARN partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Partition {
    Aws,
    Gamja,
}

impl Partition {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "aws" => Some(Self::Aws),
            "gamja" => Some(Self::Gamja),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Gamja => "gamja",
        }
    }
}

/// Parsed, validated Gamja / AWS ARN (`arn:<partition>:<service>:<region>:<account>:<resource>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arn {
    pub partition: Partition,
    pub service: String,
    pub region: String,
    pub account: String,
    pub namespace: String,
    pub resource: String,
}

impl Arn {
    /// Format the canonical ARN string preserving its parsed partition and normalized namespace.
    pub fn canonical_string(&self) -> String {
        format!(
            "arn:{}:{}:{}:{}:{}",
            self.partition.as_str(),
            self.service,
            self.region,
            self.namespace,
            self.resource
        )
    }
}

/// Normalize an ARN account/namespace field (`"000000000000"` -> `"root"`).
pub fn normalize_account_to_namespace(account: &str) -> &str {
    if account == AWS_ROOT_ACCOUNT_ALIAS {
        "root"
    } else {
        account
    }
}

fn has_unsafe_path_segments(path: &str) -> bool {
    path.split('/')
        .any(|seg| matches!(seg, "" | "." | "..") || seg.chars().any(char::is_control))
}

fn validate_resource_by_service(service: &str, namespace: &str, resource: &str) -> Result<()> {
    if resource.is_empty() || resource.len() > 4096 || resource.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid ARN resource".into()));
    }
    match service {
        "iam" => {
            if let Some(role) = resource.strip_prefix("role/") {
                if role.is_empty() || has_unsafe_path_segments(role) {
                    return Err(Error::InvalidArgument("invalid IAM role ARN".into()));
                }
            } else if let Some(key) = resource.strip_prefix("static/") {
                if namespace != "root" || key.is_empty() || key.contains('/') {
                    return Err(Error::InvalidArgument("invalid IAM static key ARN".into()));
                }
            } else if let Some(rest) = resource
                .strip_prefix("policy/")
                .or_else(|| resource.strip_prefix("namespace/"))
                .or_else(|| resource.strip_prefix("service-account/"))
            {
                if rest.is_empty() || has_unsafe_path_segments(rest) {
                    return Err(Error::InvalidArgument("invalid IAM resource ARN".into()));
                }
            } else {
                return Err(Error::InvalidArgument(
                    "unsupported IAM ARN resource".into(),
                ));
            }
        }
        "sts" => {
            let Some(tail) = resource.strip_prefix("assumed-role/") else {
                return Err(Error::InvalidArgument("invalid STS ARN resource".into()));
            };
            let Some((role, session)) = tail.split_once('/') else {
                return Err(Error::InvalidArgument(
                    "STS assumed-role ARN requires <role>/<session>".into(),
                ));
            };
            if role.is_empty() || session.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument(
                    "invalid STS assumed-role ARN".into(),
                ));
            }
        }
        "peer" => {
            let Some((role, node_id)) = resource.split_once('/') else {
                return Err(Error::InvalidArgument(
                    "peer ARN requires <role>/<node-id>".into(),
                ));
            };
            if role.is_empty() || node_id.is_empty() || node_id.contains('/') {
                return Err(Error::InvalidArgument("invalid peer ARN".into()));
            }
        }
        "s3" => {
            let (bucket, key) = match resource.split_once('/') {
                Some((b, k)) => (b, Some(k)),
                None => (resource, None),
            };
            if bucket.is_empty() || bucket.contains(['.', '/']) && bucket == ".." {
                return Err(Error::InvalidArgument("invalid S3 ARN bucket".into()));
            }
            if let Some(k) = key
                && k.split('/').any(|seg| seg == "..")
            {
                return Err(Error::InvalidArgument(
                    "S3 ARN key must not contain '..' segment".into(),
                ));
            }
        }
        "dynamodb" => {
            let Some(tail) = resource.strip_prefix("table/") else {
                return Err(Error::InvalidArgument(
                    "DynamoDB ARN requires table/<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument("invalid DynamoDB table ARN".into()));
            }
        }
        "vector" | "gamjavector" => {
            let Some(tail) = resource
                .strip_prefix("index/")
                .or_else(|| resource.strip_prefix("table/"))
            else {
                return Err(Error::InvalidArgument(
                    "Vector ARN requires index/<name> or table/<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument("invalid Vector ARN".into()));
            }
        }
        "registry" => {
            let Some(repo) = resource.strip_prefix("repository/") else {
                return Err(Error::InvalidArgument(
                    "Registry ARN requires repository/<name>".into(),
                ));
            };
            if repo.is_empty() || has_unsafe_path_segments(repo) {
                return Err(Error::InvalidArgument("invalid Registry ARN".into()));
            }
        }
        "webdav" => {
            let Some(tail) = resource.strip_prefix("share/") else {
                return Err(Error::InvalidArgument(
                    "WebDAV ARN requires share/<name>".into(),
                ));
            };
            if tail.is_empty() || tail.split('/').any(|seg| seg == ".." || seg == ".") {
                return Err(Error::InvalidArgument("invalid WebDAV ARN".into()));
            }
        }
        "platform-table" => {
            let Some(tail) = resource.strip_prefix("service/") else {
                return Err(Error::InvalidArgument(
                    "PlatformTable ARN requires service/<service>/<table>".into(),
                ));
            };
            let Some((svc, tbl)) = tail.split_once('/') else {
                return Err(Error::InvalidArgument(
                    "PlatformTable ARN requires service/<service>/<table>".into(),
                ));
            };
            if svc.is_empty() || tbl.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument(
                    "invalid PlatformTable ARN resource".into(),
                ));
            }
        }
        "secretsmanager" => {
            let Some(tail) = resource.strip_prefix("secret:") else {
                return Err(Error::InvalidArgument(
                    "SecretsManager ARN requires secret:<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument(
                    "invalid SecretsManager secret ARN".into(),
                ));
            }
        }
        "kms" => {
            let Some(tail) = resource
                .strip_prefix("key/")
                .or_else(|| resource.strip_prefix("alias/"))
            else {
                return Err(Error::InvalidArgument(
                    "KMS ARN requires key/<id> or alias/<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument("invalid KMS ARN resource".into()));
            }
        }
        "pki" | "ssh" => {
            let Some(tail) = resource.strip_prefix("role/") else {
                return Err(Error::InvalidArgument(
                    "PKI/SSH ARN requires role/<name>".into(),
                ));
            };
            if tail.is_empty() || has_unsafe_path_segments(tail) {
                return Err(Error::InvalidArgument("invalid PKI/SSH role ARN".into()));
            }
        }
        "rds-db" => {
            let Some(tail) = resource.strip_prefix("dbuser:") else {
                return Err(Error::InvalidArgument(
                    "RDS IAM DB ARN requires dbuser:<cluster>/<dbuser>".into(),
                ));
            };
            let Some((cluster, dbuser)) = tail.split_once('/') else {
                return Err(Error::InvalidArgument(
                    "RDS IAM DB ARN requires dbuser:<cluster>/<dbuser>".into(),
                ));
            };
            if cluster.is_empty()
                || dbuser.is_empty()
                || dbuser.contains('/')
                || has_unsafe_path_segments(tail)
            {
                return Err(Error::InvalidArgument("invalid RDS IAM DB ARN".into()));
            }
        }
        "rds" => {
            let Some(cluster) = resource.strip_prefix("cluster:") else {
                return Err(Error::InvalidArgument(
                    "RDS ARN requires cluster:<cluster>".into(),
                ));
            };
            if cluster.is_empty() || has_unsafe_path_segments(cluster) {
                return Err(Error::InvalidArgument("invalid RDS cluster ARN".into()));
            }
        }
        "lambda" => {
            let Some(tail) = resource.strip_prefix("function:") else {
                return Err(Error::InvalidArgument(
                    "Lambda ARN requires function:<name>[:<qualifier>]".into(),
                ));
            };
            let (name, qualifier) = match tail.split_once(':') {
                Some((n, q)) => (n, Some(q)),
                None => (tail, None),
            };
            if name.is_empty() || name.contains('/') || has_unsafe_path_segments(name) {
                return Err(Error::InvalidArgument("invalid Lambda function ARN".into()));
            }
            if let Some(q) = qualifier
                && (q.is_empty()
                    || q.contains(':')
                    || q.contains('/')
                    || has_unsafe_path_segments(q))
            {
                return Err(Error::InvalidArgument(
                    "invalid Lambda function qualifier ARN".into(),
                ));
            }
        }
        _ => {
            if resource.split('/').any(|seg| seg == "..") {
                return Err(Error::InvalidArgument(
                    "ARN resource must not contain '..'".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Parse and validate an AWS or Gamja ARN.
pub fn parse_arn(raw: &str) -> Result<Arn> {
    if raw.is_empty() || raw.len() > 4096 || raw.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(
            "invalid ARN length or characters".into(),
        ));
    }
    let mut parts = raw.splitn(6, ':');
    let Some("arn") = parts.next() else {
        return Err(Error::InvalidArgument("ARN must begin with 'arn:'".into()));
    };
    let partition = parts
        .next()
        .and_then(Partition::parse)
        .ok_or_else(|| Error::InvalidArgument("unsupported ARN partition".into()))?;
    let raw_service = parts
        .next()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .ok_or_else(|| Error::InvalidArgument("invalid ARN service".into()))?;
    let service = raw_service.to_ascii_lowercase();
    let region = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument("missing ARN region".into()))?;
    if region.chars().any(char::is_whitespace) {
        return Err(Error::InvalidArgument("invalid ARN region".into()));
    }
    let account = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument("missing ARN account/namespace".into()))?;
    let resource = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument("missing ARN resource".into()))?;

    let namespace = normalize_account_to_namespace(account);
    if !namespace.is_empty() {
        validate_namespace(namespace)?;
    }
    validate_resource_by_service(&service, namespace, resource)?;

    Ok(Arn {
        partition,
        service,
        region: region.to_owned(),
        account: account.to_owned(),
        namespace: namespace.to_owned(),
        resource: resource.to_owned(),
    })
}

/// Extract `(canonical_namespace, role_name)` from `arn:{aws,gamja}:iam::<ns-or-000000000000>:role/<name>`.
pub fn canonical_role_key(role_arn: &str) -> Result<(String, String)> {
    let parsed = parse_arn(role_arn)?;
    if parsed.service != "iam" || parsed.namespace.is_empty() {
        return Err(Error::InvalidArgument("expected IAM role ARN".into()));
    }
    let Some(role_name) = parsed.resource.strip_prefix("role/") else {
        return Err(Error::InvalidArgument(
            "expected IAM role/<name> ARN".into(),
        ));
    };
    Ok((parsed.namespace, role_name.to_owned()))
}

/// Format STS `AssumedRoleUser.Arn` in the partition matching `requested_role_arn` (`aws` vs `gamja`).
pub fn format_assumed_role_user_arn(
    requested_role_arn: &str,
    session_name: &str,
) -> Result<String> {
    if session_name.is_empty()
        || session_name.len() > 128
        || session_name.contains('/')
        || session_name.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(
            "invalid STS role session name".into(),
        ));
    }
    let parsed = parse_arn(requested_role_arn)?;
    if parsed.service != "iam" || parsed.namespace.is_empty() {
        return Err(Error::InvalidArgument("expected IAM role ARN".into()));
    }
    let Some(role_name) = parsed.resource.strip_prefix("role/") else {
        return Err(Error::InvalidArgument(
            "expected IAM role/<name> ARN".into(),
        ));
    };
    Ok(format!(
        "arn:{}:sts::{}:assumed-role/{}/{}",
        parsed.partition.as_str(),
        parsed.account,
        role_name,
        session_name
    ))
}

/// Split an ARN string into its 6 `:`-delimited components (`arn:partition:service:region:account:resource`).
pub fn split_arn_parts(raw: &str) -> Option<[&str; 6]> {
    let mut parts = raw.splitn(6, ':');
    let p0 = parts.next()?;
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    let p4 = parts.next()?;
    let p5 = parts.next()?;
    if p0 != "arn" {
        return None;
    }
    Some([p0, p1, p2, p3, p4, p5])
}

fn canonical_service_for_match(svc: &str) -> &str {
    if svc.eq_ignore_ascii_case("vector") || svc.eq_ignore_ascii_case("gamjavector") {
        "vector"
    } else {
        svc
    }
}

fn partition_matches(pat: &str, cand: &str, allow_wildcards: bool) -> bool {
    if allow_wildcards && pat == "*" {
        return true;
    }
    if (pat == "aws" || pat == "gamja") && (cand == "aws" || cand == "gamja") {
        return true;
    }
    if allow_wildcards {
        glob_match(pat, cand)
    } else {
        pat == cand
    }
}

fn account_matches(pat: &str, cand: &str, allow_wildcards: bool) -> bool {
    if allow_wildcards && pat == "*" {
        return true;
    }
    let p_norm = normalize_account_to_namespace(pat);
    let c_norm = normalize_account_to_namespace(cand);
    if allow_wildcards {
        glob_match(p_norm, c_norm)
    } else {
        p_norm == c_norm
    }
}

fn section_matches(pat: &str, cand: &str, allow_wildcards: bool) -> bool {
    if allow_wildcards {
        glob_match(pat, cand)
    } else {
        pat == cand
    }
}

/// Match an ARN pattern against a candidate ARN with dual `aws`/`gamja` partition,
/// `000000000000`/`root` namespace, and `vector`/`gamjavector` service normalization.
///
/// When `allow_wildcards` is `false` (`ArnEquals`/`ArnNotEquals`), `*` and `?` match literally.
pub fn match_arn(pattern: &str, candidate: &str, allow_wildcards: bool) -> bool {
    if allow_wildcards && pattern == "*" {
        return true;
    }
    let (Some(p), Some(c)) = (split_arn_parts(pattern), split_arn_parts(candidate)) else {
        return section_matches(pattern, candidate, allow_wildcards);
    };
    partition_matches(p[1], c[1], allow_wildcards)
        && section_matches(
            canonical_service_for_match(p[2]),
            canonical_service_for_match(c[2]),
            allow_wildcards,
        )
        && section_matches(p[3], c[3], allow_wildcards)
        && account_matches(p[4], c[4], allow_wildcards)
        && section_matches(p[5], c[5], allow_wildcards)
}
