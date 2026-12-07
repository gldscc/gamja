//! OCI Registry Role-First JWT / WebIdentity entry and `auth::authz::Authorizer` enforcement.

use crate::config::RegistryGatewayConfig;
use auth::http::{front_door::TrustedProxy, role_session::RoleSessionResolver};
use gateway_kit::security::SecuritySyncTracker;
use http::HeaderMap;
use model::{Error, Result, time::now_ms};
use registry::{Action, Authorizer};
use std::{net::IpAddr, sync::Arc};

pub struct IdentityAuthorizer {
    roles: RoleSessionResolver,
    host: String,
    default_port: u16,
    proxy: TrustedProxy,
    insecure_loopback: bool,
    sync_tracker: Arc<SecuritySyncTracker>,
}

impl IdentityAuthorizer {
    pub fn new(
        authority: Arc<auth::Authority>,
        config: &RegistryGatewayConfig,
        sync_tracker: Arc<SecuritySyncTracker>,
    ) -> Result<Self> {
        let origin = config.origin_url()?;
        Ok(Self {
            roles: RoleSessionResolver::new(
                authority,
                config.authz.role_claim.clone(),
                "gw-registry",
            ),
            host: origin[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
            default_port: if origin.scheme() == "https" { 443 } else { 80 },
            proxy: TrustedProxy::parse(
                config.origin.trusted_proxy_ips.clone(),
                &config.origin.trusted_proxy_cidrs,
                "invalid registry proxy network",
            )?,
            insecure_loopback: config.origin.allow_insecure_loopback
                && config.base.bind.ip().is_loopback(),
            sync_tracker,
        })
    }

    fn transport(
        &self,
        peer: IpAddr,
        headers: &HeaderMap,
    ) -> Result<auth::http::front_door::FrontDoorTransport> {
        self.proxy.verify_host_and_resolve_transport(
            peer,
            &self.host,
            self.default_port,
            self.insecure_loopback,
            headers,
        )
    }
}

fn iam_action_and_resource(action: Action, repository: Option<&str>) -> (&'static str, String) {
    let iam_action = match action {
        Action::Discover => "registry:Discover",
        Action::Catalog => "registry:Catalog",
        Action::Pull => "registry:Pull",
        Action::Push => "registry:Push",
        Action::Delete => "registry:Delete",
    };
    let resource = match repository {
        Some(repo) => format!("arn:gamja:registry:::repository/{repo}"),
        None => "arn:gamja:registry:::catalog".to_owned(),
    };
    (iam_action, resource)
}

#[async_trait::async_trait]
impl Authorizer for IdentityAuthorizer {
    async fn authorize(
        &self,
        peer: IpAddr,
        headers: &HeaderMap,
        repository: Option<&str>,
        action: Action,
    ) -> Result<Option<String>> {
        let transport = self.transport(peer, headers)?;
        if self.sync_tracker.is_stale_configured(now_ms()) {
            return Ok(None);
        }
        let is_write = matches!(action, Action::Push | Action::Delete);
        let Some(session) = self.roles.authenticate(headers, is_write).await? else {
            return Ok(None);
        };
        let (iam_action, resource) = iam_action_and_resource(action, repository);
        let mut req = auth::authz::AuthzRequest::new(iam_action, &resource);
        req.source_ip = transport.source_ip;
        req.secure_transport = transport.secure_transport;
        let decision = self
            .roles
            .authority()
            .authorizer()
            .authorize(&session.principal, &req)?;
        if decision.is_allow() {
            return Ok(Some(session.principal_id));
        }
        Err(Error::Unauthorized)
    }

    fn challenge(&self, _repository: Option<&str>, _action: Action) -> String {
        "Basic realm=\"Gamja Registry\", charset=\"UTF-8\"".into()
    }
}
