//! HTTP handlers and caller-scoped query/get operations for `/auth/v1/denials`.

use crate::{
    Authority,
    authz::{
        AccessDenialPage, AccessDenialRecord, ListDenialsQuery, MAX_DENIAL_PAGE_LIMIT,
        denial::store::denial_owner_id, types::AuthzRequest,
    },
    http::wire,
};
use bytes::Bytes;
use contracts::{
    authz::{Arn, Decision, Principal},
    iam_actions::iam,
};
use http::Response;
use http_body_util::Full;
use model::{Error, Result};

const MAX_REQUEST_ID_LEN: usize = 128;
const DENIAL_CURSOR_PAYLOAD: usize = 2 + MAX_REQUEST_ID_LEN;
const DENIAL_CURSOR_DOMAIN: &str = "denial-cursor-v1";

impl Authority {
    /// Handle `GET /auth/v1/denials` (`ListAccessDenials`).
    pub(crate) async fn handle_list_denials(
        &self,
        query: &str,
        cookie: &str,
    ) -> Result<Response<Full<Bytes>>> {
        let caller = self
            .authorize_authz_route_authenticated(cookie, None)
            .await?;
        let parsed = parse_list_denials_query(query)?;
        let caller_account = caller
            .principal
            .as_ref()
            .map_or("root", Principal::namespace);
        if let Some(ref requested_account) = parsed.account
            && requested_account != caller_account
        {
            return Err(Error::Unauthorized);
        }
        let page = self
            .list_access_denials(caller.principal.as_ref(), parsed.query)
            .await?;
        wire::json(&page)
    }

    /// Handle `GET /auth/v1/denials/{request_id}` (`GetAccessDenial`).
    pub(crate) async fn handle_get_denial(
        &self,
        request_id: &str,
        cookie: &str,
    ) -> Result<Response<Full<Bytes>>> {
        validate_request_id_param(request_id)?;
        let caller = self
            .authorize_authz_route_authenticated(cookie, None)
            .await?;
        let record = self
            .get_access_denial(caller.principal.as_ref(), request_id)
            .await?
            .ok_or(Error::NotFound)?;
        wire::json(&record)
    }

    /// Retrieve a single access denial for `caller_principal` (or local root admin when `None`).
    ///
    /// Enforces strict account isolation (only `caller_account` partition is queried), allows
    /// self-reads without `iam:GetAccessDenial`, requires `iam:GetAccessDenial` on
    /// `arn:gamja:iam::{account}:denial/{request_id}` for cross-principal reads in the same
    /// account, and applies the D2 [`Authorizer::filter_trace_for_viewer`] trace filter at read time.
    pub async fn get_access_denial(
        &self,
        caller_principal: Option<&Principal>,
        request_id: &str,
    ) -> Result<Option<AccessDenialRecord>> {
        validate_request_id_param(request_id)?;
        let caller_account = caller_principal
            .map_or("root", Principal::namespace)
            .to_owned();
        let request_id_owned = request_id.to_owned();
        let store = self.denial_store().clone();
        let authorizer = self.authorizer().clone();
        let viewer = caller_principal.cloned();

        self.run_authz_blocking(move || {
            if authorizer.security_is_stale() {
                return Err(Error::Unauthorized);
            }
            let authorize = |record_owner: Option<&str>| {
                let Some(principal) = &viewer else {
                    return Ok(());
                };
                if record_owner.is_some() && denial_owner_id(principal).as_deref() == record_owner {
                    return Ok(());
                }
                let resource = Arn::iam_denial(&caller_account, &request_id_owned).to_gamja_arn();
                let decision = authorizer.authorize(
                    principal,
                    &AuthzRequest::new(iam::GET_ACCESS_DENIAL, &resource),
                )?;
                if decision != Decision::Allow {
                    return Err(Error::Unauthorized);
                }
                Ok(())
            };
            let Some(mut record) =
                store.get_denial(&caller_account, &request_id_owned, authorize)?
            else {
                return Ok(None);
            };
            record.trace = authorizer.filter_trace_for_viewer(
                viewer.as_ref(),
                &record.account,
                record.trace,
            )?;
            Ok(Some(record))
        })
        .await
    }

    /// List access denials for `caller_principal` (or local root admin when `None`).
    ///
    /// Enforces strict account isolation, allows self-reads without `iam:ListAccessDenials`,
    /// requires `iam:ListAccessDenials` on `arn:gamja:iam::{account}:denial/*` for cross-principal
    /// reads, and applies the D2 trace filter to every returned item for the reader.
    pub async fn list_access_denials(
        &self,
        caller_principal: Option<&Principal>,
        mut query: ListDenialsQuery,
    ) -> Result<AccessDenialPage> {
        let caller_account = caller_principal
            .map_or("root", Principal::namespace)
            .to_owned();
        let store = self.denial_store().clone();
        let authorizer = self.authorizer().clone();
        let viewer = caller_principal.cloned();

        let owner = viewer
            .as_ref()
            .map(|principal| denial_owner_id(principal).ok_or(Error::Unauthorized))
            .transpose()?;
        let cursor_subject = owner.clone().unwrap_or_else(|| "local-root".to_owned());
        let scope = serde_json::to_string(&(
            &caller_account,
            &query.principal_arn,
            &query.action,
            query.since_ms,
        ))
        .map_err(Error::backend)?;
        query.page = query
            .page
            .as_deref()
            .map(|token| {
                self.open_position::<DENIAL_CURSOR_PAYLOAD>(
                    DENIAL_CURSOR_DOMAIN,
                    &cursor_subject,
                    &scope,
                    token,
                )
            })
            .transpose()?;
        let mut page = self
            .run_authz_blocking(move || {
                if authorizer.security_is_stale() {
                    return Err(Error::Unauthorized);
                }
                let required_owner = if let Some(principal) = &viewer {
                    let resource = Arn::iam_denial(&caller_account, "*").to_gamja_arn();
                    let caps = authorizer.capabilities(
                        principal,
                        &[AuthzRequest::new(iam::LIST_ACCESS_DENIALS, &resource)],
                    )?;
                    if caps.first().is_some_and(|cap| cap.decision.is_allow()) {
                        None
                    } else {
                        owner.as_deref()
                    }
                } else {
                    None
                };
                let mut page = store.list_denials(&caller_account, &query, required_owner)?;
                for record in &mut page.items {
                    let trace = std::mem::replace(
                        &mut record.trace,
                        contracts::authz::EvalTrace {
                            decision: contracts::authz::Decision::Deny(
                                contracts::authz::DenyReason::new(record.deny_reason),
                            ),
                            deciding_stage: contracts::authz::EvalStage::FinalDecision,
                            sources: Vec::new(),
                            truncated: record.truncated,
                        },
                    );
                    record.trace = authorizer.filter_trace_for_viewer(
                        viewer.as_ref(),
                        &record.account,
                        trace,
                    )?;
                }
                Ok(page)
            })
            .await?;
        page.next_page = page
            .next_page
            .as_deref()
            .map(|position| {
                self.seal_position::<DENIAL_CURSOR_PAYLOAD>(
                    DENIAL_CURSOR_DOMAIN,
                    &cursor_subject,
                    &scope,
                    position,
                )
            })
            .transpose()?;
        Ok(page)
    }
}

struct ParsedListDenialsQuery {
    account: Option<String>,
    query: ListDenialsQuery,
}

fn parse_list_denials_query(raw: &str) -> Result<ParsedListDenialsQuery> {
    let mut account = None;
    let mut query = ListDenialsQuery::default();
    for (k, v) in model::encoding::parse_urlencoded_map(raw.as_bytes(), 64) {
        match k.as_str() {
            "account" if !v.is_empty() => account = Some(v),
            "principal_arn" if !v.is_empty() => query.principal_arn = Some(v),
            "action" if !v.is_empty() => query.action = Some(v),
            "since_ms" if !v.is_empty() => {
                let ts = v
                    .parse::<u64>()
                    .map_err(|_| Error::InvalidArgument("invalid since_ms parameter".into()))?;
                query.since_ms = Some(ts);
            }
            "page" if !v.is_empty() => query.page = Some(v),
            "limit" if !v.is_empty() => {
                let n = v
                    .parse::<usize>()
                    .map_err(|_| Error::InvalidArgument("invalid limit parameter".into()))?;
                if n == 0 {
                    return Err(Error::InvalidArgument(
                        "limit parameter must be greater than zero".into(),
                    ));
                }
                query.limit = Some(n.min(MAX_DENIAL_PAGE_LIMIT));
            }
            _ => {}
        }
    }
    Ok(ParsedListDenialsQuery { account, query })
}

fn validate_request_id_param(request_id: &str) -> Result<()> {
    if request_id.is_empty()
        || request_id.len() > MAX_REQUEST_ID_LEN
        || request_id.contains('/')
        || request_id.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(
            "invalid denial request_id path parameter".into(),
        ));
    }
    Ok(())
}
