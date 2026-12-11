//! `_gamja.auth.denials` platform-table persistence store keyed by `(account, request_id)`.

use super::codec::{decode_trace, encode_trace};
use crate::authz::types::AuthzRequest;
use contracts::{
    RequestId,
    authz::{Decision, DenyKind, DenyReason, EvalStage, EvalTrace, Principal, canonical_service},
    table::{
        AttributeValue, GetItemReq, Item, KeyCondition, KeyScalar, PlatformTableClient, PutItemReq,
        QueryReq, ReturnValues, TableKey,
        platform_specs::{AUTH_DENIALS_TTL_ATTR, auth_denials_spec},
    },
};
use model::{
    Error, Result,
    time::{Clock, SystemClock},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

/// Retention period for stored access denials (`7 days` = `604_800` seconds).
pub const ACCESS_DENIAL_TTL_SECS: u64 = 7 * 86_400;
/// Default page size returned by `ListAccessDenials`.
pub const DEFAULT_DENIAL_PAGE_LIMIT: usize = 50;
/// Maximum page size accepted by `ListAccessDenials`.
pub const MAX_DENIAL_PAGE_LIMIT: usize = 200;
/// Bounded maximum number of underlying partition pages scanned per `ListAccessDenials` call.
const MAX_QUERY_SCAN_PAGES: usize = 16;

const ATTR_ACCOUNT: &str = "account";
const ATTR_REQUEST_ID: &str = "request_id";
const ATTR_AT_MS: &str = "at_ms";
const ATTR_PRINCIPAL_ARN: &str = "principal_arn";
const ATTR_OWNER_ID: &str = "owner_id";
const ATTR_ACTION: &str = "action";
const ATTR_RESOURCE: &str = "resource";
const ATTR_SERVICE: &str = "service";
const ATTR_DENY_REASON: &str = "deny_reason";
const ATTR_TRACE: &str = "trace";
const ATTR_TRUNCATED: &str = "truncated";
const ATTR_SOURCE_IP: &str = "source_ip";
const ATTR_TTL: &str = AUTH_DENIALS_TTL_ATTR;

/// Persistent access-denial record stored in `_gamja.auth.denials`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessDenialRecord {
    pub account: String,
    pub request_id: String,
    pub at_ms: u64,
    pub principal_arn: String,
    #[serde(skip)]
    pub(crate) owner_id: Option<String>,
    pub action: String,
    pub resource: String,
    pub service: String,
    pub deny_reason: DenyKind,
    pub trace: EvalTrace,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    pub ttl: u64,
}

impl AccessDenialRecord {
    /// Compute the 7-day Unix epoch-second TTL for a denial recorded at `at_ms`.
    pub const fn ttl_for_at_ms(at_ms: u64) -> u64 {
        (at_ms / 1_000).saturating_add(ACCESS_DENIAL_TTL_SECS)
    }

    /// Construct a denial record from an evaluated authorization denial.
    pub fn from_deny(
        principal: &Principal,
        req: &AuthzRequest<'_>,
        reason: &DenyReason,
        at_ms: u64,
    ) -> Self {
        let request_id = req
            .request_id
            .or_else(|| {
                model::log::current_request_id().and_then(|id| RequestId::parse_strict(&id).ok())
            })
            .or_else(|| RequestId::try_new().ok())
            .map(|id| id.to_string())
            .unwrap_or_else(|| format!("req-{at_ms}"));
        let service = req
            .action
            .split_once(':')
            .map(|(svc, _)| canonical_service(svc).to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let trace = reason.trace().cloned().unwrap_or_else(|| EvalTrace {
            decision: Decision::Deny(DenyReason::new(reason.kind)),
            deciding_stage: EvalStage::FinalDecision,
            sources: Vec::new(),
            truncated: false,
        });
        let truncated = trace.truncated;
        Self {
            account: principal.namespace().to_owned(),
            request_id,
            at_ms,
            principal_arn: principal.arn().to_owned(),
            owner_id: denial_owner_id(principal),
            action: req.action.to_owned(),
            resource: req.resource.to_owned(),
            service,
            deny_reason: reason.kind,
            trace,
            truncated,
            source_ip: req.source_ip.map(|ip| ip.to_string()),
            ttl: Self::ttl_for_at_ms(at_ms),
        }
    }
}

/// Use authenticated issuer and subject across session and credential types. Keys without
/// a federated identity only match the exact credential, and anonymous denials have no owner.
pub(crate) fn denial_owner_id(principal: &Principal) -> Option<String> {
    if !principal.is_authenticated() {
        return None;
    }
    let identity = match (principal.issuer(), principal.sub()) {
        (Some(issuer), Some(sub)) => ("subject", issuer, sub),
        _ => ("access_key", "", principal.access_key_id()?),
    };
    // Length framing keeps distinct issuer/subject tuples distinct even with delimiters in claims.
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    digest.update(b"gamja-denial-owner-v1\0");
    digest.update(identity.0.as_bytes());
    digest.update(&(identity.1.len() as u64).to_be_bytes());
    digest.update(identity.1.as_bytes());
    digest.update(identity.2.as_bytes());
    Some(model::hex::encode(digest.finish().as_ref()))
}

/// Filter and pagination parameters for `ListAccessDenials`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListDenialsQuery {
    pub principal_arn: Option<String>,
    pub action: Option<String>,
    pub since_ms: Option<u64>,
    pub page: Option<String>,
    pub limit: Option<usize>,
}

/// Paginated response returned by `ListAccessDenials`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessDenialPage {
    pub items: Vec<AccessDenialRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_page: Option<String>,
}

/// Port implemented by durable denial-record storage backends consumed by [`super::DenialWriter`].
pub trait DenialStoragePort: Send + Sync {
    fn put_denial(&self, record: &AccessDenialRecord) -> Result<()>;
}

/// Platform-table store over `_gamja.auth.denials` (`pk = account`, `sk = request_id`, `ttl`).
#[derive(Clone)]
pub struct AccessDenialStore {
    tables: PlatformTableClient,
    clock: Arc<dyn Clock>,
}

impl AccessDenialStore {
    pub fn new(tables: PlatformTableClient) -> Self {
        Self::with_clock(tables, Arc::new(SystemClock))
    }

    pub fn with_clock(tables: PlatformTableClient, clock: Arc<dyn Clock>) -> Self {
        Self { tables, clock }
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Persist a single access-denial record into `_gamja.auth.denials`.
    pub fn put_denial(&self, record: &AccessDenialRecord) -> Result<()> {
        let table_id = self.tables.ensure_table(&auth_denials_spec())?;
        let encoded = encode_trace(&record.trace)?;
        let mut attrs = BTreeMap::new();
        attrs.insert(
            ATTR_ACCOUNT.to_owned(),
            AttributeValue::S(record.account.clone()),
        );
        attrs.insert(
            ATTR_REQUEST_ID.to_owned(),
            AttributeValue::S(record.request_id.clone()),
        );
        attrs.insert(
            ATTR_AT_MS.to_owned(),
            AttributeValue::N(record.at_ms.to_string()),
        );
        attrs.insert(
            ATTR_PRINCIPAL_ARN.to_owned(),
            AttributeValue::S(record.principal_arn.clone()),
        );
        if let Some(owner_id) = &record.owner_id {
            attrs.insert(
                ATTR_OWNER_ID.to_owned(),
                AttributeValue::S(owner_id.clone()),
            );
        }
        attrs.insert(
            ATTR_ACTION.to_owned(),
            AttributeValue::S(record.action.clone()),
        );
        attrs.insert(
            ATTR_RESOURCE.to_owned(),
            AttributeValue::S(record.resource.clone()),
        );
        attrs.insert(
            ATTR_SERVICE.to_owned(),
            AttributeValue::S(record.service.clone()),
        );
        attrs.insert(
            ATTR_DENY_REASON.to_owned(),
            AttributeValue::S(deny_kind_as_str(record.deny_reason).to_owned()),
        );
        attrs.insert(ATTR_TRACE.to_owned(), AttributeValue::B(encoded.bytes));
        attrs.insert(
            ATTR_TRUNCATED.to_owned(),
            AttributeValue::Bool(encoded.truncated || record.truncated),
        );
        if let Some(ref source_ip) = record.source_ip {
            attrs.insert(
                ATTR_SOURCE_IP.to_owned(),
                AttributeValue::S(source_ip.clone()),
            );
        }
        attrs.insert(
            ATTR_TTL.to_owned(),
            AttributeValue::N(record.ttl.to_string()),
        );
        self.tables.tables().put_item(&PutItemReq {
            table_id,
            item: attrs,
            condition: Some(contracts::table::platform_specs::auth_denials_insert_condition()),
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    /// Fetch a non-expired access denial by `(account, request_id)`.
    pub(crate) fn get_denial(
        &self,
        account: &str,
        request_id: &str,
        authorize: impl FnOnce(Option<&str>) -> Result<()>,
    ) -> Result<Option<AccessDenialRecord>> {
        let Some(table_id) = self.tables.ensure_or_resolve(&auth_denials_spec())? else {
            return Ok(None);
        };
        let resp = self.tables.tables().get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(account.to_owned()),
                sk: Some(KeyScalar::String(request_id.to_owned())),
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
        })?;
        let Some(item) = resp.item else {
            return Ok(None);
        };
        if req_u64(&item, ATTR_TTL)? <= self.clock.now_secs() {
            return Ok(None);
        }
        authorize(owner_id(&item))?;
        decode_item(&item).map(Some)
    }

    /// List non-expired access denials for `account`, newest `request_id` first, with bounded scan work.
    pub(crate) fn list_denials(
        &self,
        account: &str,
        query: &ListDenialsQuery,
        required_owner: Option<&str>,
    ) -> Result<AccessDenialPage> {
        if let Some(ref cursor) = query.page
            && (cursor.is_empty() || cursor.len() > 128 || cursor.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument("invalid denials page cursor".into()));
        }
        let limit = query
            .limit
            .unwrap_or(DEFAULT_DENIAL_PAGE_LIMIT)
            .clamp(1, MAX_DENIAL_PAGE_LIMIT);
        let Some(table_id) = self.tables.ensure_or_resolve(&auth_denials_spec())? else {
            return Ok(AccessDenialPage {
                items: Vec::new(),
                next_page: None,
            });
        };
        let now_secs = self.clock.now_secs();
        let mut exclusive_start_key = query.page.as_ref().map(|cursor| TableKey {
            pk: KeyScalar::String(account.to_owned()),
            sk: Some(KeyScalar::String(cursor.clone())),
        });

        let mut items = Vec::with_capacity(limit);
        let mut next_page = None;
        for _ in 0..MAX_QUERY_SCAN_PAGES {
            let resp = self.tables.tables().query(&QueryReq {
                table_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: format!("{ATTR_ACCOUNT} = :pk"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".to_owned(),
                        AttributeValue::S(account.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                scan_index_forward: false,
                limit,
                exclusive_start_key: exclusive_start_key.take(),
                consistent_read: false,
            })?;
            let batch_len = resp.items.len();
            let mut stopped_early = false;
            for (idx, item) in resp.items.into_iter().enumerate() {
                if required_owner.is_some_and(|id| owner_id(&item) != Some(id))
                    || req_u64(&item, ATTR_TTL)? <= now_secs
                    || !matches_query(&item, query)?
                {
                    continue;
                }
                let record = decode_item(&item)?;
                let cursor_id = record.request_id.clone();
                items.push(record);
                if items.len() >= limit {
                    let has_more_in_batch = idx + 1 < batch_len;
                    if has_more_in_batch || resp.last_evaluated_key.is_some() {
                        next_page = Some(cursor_id);
                    }
                    stopped_early = true;
                    break;
                }
            }
            if stopped_early {
                break;
            }
            let Some(last_key) = resp.last_evaluated_key else {
                break;
            };
            exclusive_start_key = Some(last_key);
        }

        if next_page.is_none()
            && let Some(TableKey {
                sk: Some(KeyScalar::String(cursor)),
                ..
            }) = exclusive_start_key
        {
            next_page = Some(cursor);
        }

        Ok(AccessDenialPage { items, next_page })
    }
}

impl DenialStoragePort for AccessDenialStore {
    fn put_denial(&self, record: &AccessDenialRecord) -> Result<()> {
        Self::put_denial(self, record)
    }
}

fn owner_id(item: &Item) -> Option<&str> {
    match item.get(ATTR_OWNER_ID) {
        Some(AttributeValue::S(id)) => Some(id),
        _ => None,
    }
}

fn matches_query(item: &Item, query: &ListDenialsQuery) -> Result<bool> {
    if let Some(ref principal_arn) = query.principal_arn
        && req_str(item, ATTR_PRINCIPAL_ARN)? != principal_arn.as_str()
    {
        return Ok(false);
    }
    if let Some(ref action) = query.action
        && !req_str(item, ATTR_ACTION)?.eq_ignore_ascii_case(action)
    {
        return Ok(false);
    }
    if let Some(since_ms) = query.since_ms
        && req_u64(item, ATTR_AT_MS)? < since_ms
    {
        return Ok(false);
    }
    Ok(true)
}

fn decode_item(item: &Item) -> Result<AccessDenialRecord> {
    let account = req_str(item, ATTR_ACCOUNT)?.to_owned();
    let request_id = req_str(item, ATTR_REQUEST_ID)?.to_owned();
    let at_ms = req_u64(item, ATTR_AT_MS)?;
    let principal_arn = req_str(item, ATTR_PRINCIPAL_ARN)?.to_owned();
    let action = req_str(item, ATTR_ACTION)?.to_owned();
    let resource = req_str(item, ATTR_RESOURCE)?.to_owned();
    let service = req_str(item, ATTR_SERVICE)?.to_owned();
    let deny_reason = parse_deny_kind(req_str(item, ATTR_DENY_REASON)?)?;
    let trace_bytes = match item.get(ATTR_TRACE) {
        Some(AttributeValue::B(bytes)) => bytes.as_slice(),
        _ => {
            return Err(Error::Corruption(
                "missing or invalid denial trace bytes".into(),
            ));
        }
    };
    let mut trace = decode_trace(trace_bytes)?;
    let truncated_attr = match item.get(ATTR_TRUNCATED) {
        Some(AttributeValue::Bool(b)) => *b,
        None => trace.truncated,
        _ => {
            return Err(Error::Corruption(
                "invalid denial truncated attribute".into(),
            ));
        }
    };
    let truncated = truncated_attr || trace.truncated;
    trace.truncated = truncated;
    let source_ip = match item.get(ATTR_SOURCE_IP) {
        Some(AttributeValue::S(ip)) => Some(ip.clone()),
        None => None,
        _ => {
            return Err(Error::Corruption(
                "invalid denial source_ip attribute".into(),
            ));
        }
    };
    let ttl = req_u64(item, ATTR_TTL)?;
    Ok(AccessDenialRecord {
        account,
        request_id,
        at_ms,
        principal_arn,
        owner_id: owner_id(item).map(str::to_owned),
        action,
        resource,
        service,
        deny_reason,
        trace,
        truncated,
        source_ip,
        ttl,
    })
}

fn req_str<'a>(item: &'a Item, attr: &str) -> Result<&'a str> {
    match item.get(attr) {
        Some(AttributeValue::S(s)) => Ok(s),
        _ => Err(Error::Corruption(
            format!("missing or invalid string attribute '{attr}' in denial item").into(),
        )),
    }
}

fn req_u64(item: &Item, attr: &str) -> Result<u64> {
    match item.get(attr) {
        Some(AttributeValue::N(n)) => n.parse::<u64>().map_err(|_| {
            Error::Corruption(format!("invalid numeric attribute '{attr}' in denial item").into())
        }),
        _ => Err(Error::Corruption(
            format!("missing or invalid numeric attribute '{attr}' in denial item").into(),
        )),
    }
}

pub(crate) const fn deny_kind_as_str(kind: DenyKind) -> &'static str {
    match kind {
        DenyKind::Credential => "credential",
        DenyKind::Quarantine => "quarantine",
        DenyKind::Staleness => "staleness",
        DenyKind::ExplicitDeny => "explicit_deny",
        DenyKind::ImplicitDeny => "implicit_deny",
        DenyKind::AuthoringBoundary => "authoring_boundary",
        DenyKind::PermissionBoundary => "permission_boundary",
        DenyKind::SessionPolicy => "session_policy",
    }
}

fn parse_deny_kind(raw: &str) -> Result<DenyKind> {
    match raw {
        "credential" => Ok(DenyKind::Credential),
        "quarantine" => Ok(DenyKind::Quarantine),
        "staleness" => Ok(DenyKind::Staleness),
        "explicit_deny" => Ok(DenyKind::ExplicitDeny),
        "implicit_deny" => Ok(DenyKind::ImplicitDeny),
        "authoring_boundary" => Ok(DenyKind::AuthoringBoundary),
        "permission_boundary" => Ok(DenyKind::PermissionBoundary),
        "session_policy" => Ok(DenyKind::SessionPolicy),
        _ => Err(Error::Corruption(
            format!("unknown denial reason '{raw}'").into(),
        )),
    }
}
