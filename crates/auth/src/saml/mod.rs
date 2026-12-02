//! SAML 2.0 Service Provider: SP metadata, AuthnRequest SSO redirect, and signed Assertion ACS.
pub(crate) mod xml;

use crate::{
    Authority, LoginStart,
    identity::{Identity, IdentityProvider},
    records::Kind,
    session::{FLOWS, Flow, Principal},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use model::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

/// Shared SAML 2.0 IdP endpoint, attribute-mapping, and display metadata composed by both
/// [`SamlConfig`] and [`crate::SamlFileSettings`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamlCore {
    pub entity_id: String,
    pub sso_url: String,
    #[serde(default)]
    pub sp_entity_id: Option<String>,
    #[serde(default = "default_groups_attr", deserialize_with = "de_groups_attr")]
    pub groups_attribute: String,
    #[serde(default = "default_roles_attr", deserialize_with = "de_roles_attr")]
    pub roles_attribute: String,
    #[serde(default = "default_email_attr", deserialize_with = "de_email_attr")]
    pub email_attribute: String,
    #[serde(default = "default_name_attr", deserialize_with = "de_name_attr")]
    pub name_attribute: String,
    #[serde(default)]
    pub label: Option<String>,
}

impl SamlCore {
    /// Construct a [`SamlCore`] with canonical default attribute names.
    pub fn new(entity_id: impl Into<String>, sso_url: impl Into<String>) -> Self {
        Self {
            entity_id: entity_id.into(),
            sso_url: sso_url.into(),
            sp_entity_id: None,
            groups_attribute: default_groups_attr(),
            roles_attribute: default_roles_attr(),
            email_attribute: default_email_attr(),
            name_attribute: default_name_attr(),
            label: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SamlConfigWire")]
pub struct SamlConfig {
    #[serde(flatten)]
    pub core: SamlCore,
    pub idp_certificate_pem: String,
    #[serde(default = "default_skew")]
    pub clock_skew_secs: u64,
}

#[derive(Deserialize)]
struct SamlConfigWire {
    #[serde(flatten)]
    core: SamlCore,
    idp_certificate_pem: String,
    #[serde(default = "default_skew")]
    clock_skew_secs: u64,
    #[serde(flatten)]
    _deny_unknown: contracts::validation::RejectUnknownFields,
}

impl From<SamlConfigWire> for SamlConfig {
    fn from(w: SamlConfigWire) -> Self {
        Self {
            core: w.core,
            idp_certificate_pem: w.idp_certificate_pem,
            clock_skew_secs: w.clock_skew_secs,
        }
    }
}

fn default_groups_attr() -> String {
    "groups".into()
}
fn default_roles_attr() -> String {
    "roles".into()
}
fn default_email_attr() -> String {
    "email".into()
}
fn default_name_attr() -> String {
    "displayName".into()
}
fn de_or_default<'de, D: Deserializer<'de>>(
    d: D,
    fallback: fn() -> String,
) -> std::result::Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_else(fallback))
}
fn de_groups_attr<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    de_or_default(d, default_groups_attr)
}
fn de_roles_attr<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    de_or_default(d, default_roles_attr)
}
fn de_email_attr<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    de_or_default(d, default_email_attr)
}
fn de_name_attr<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    de_or_default(d, default_name_attr)
}
const fn default_skew() -> u64 {
    60
}

impl SamlConfig {
    pub fn validate(&self, allow_http: bool) -> Result<()> {
        let sso = url::Url::parse(&self.core.sso_url)
            .map_err(|e| Error::invalid_input("invalid SAML sso_url", e))?;
        if self.core.entity_id.is_empty()
            || self.core.entity_id.len() > 2048
            || self.core.sso_url.len() > 2048
            || !crate::secure_url(&sso, allow_http)
            || self
                .core
                .sp_entity_id
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 2048)
            || self.clock_skew_secs > 300
            || self
                .core
                .label
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 64 || v.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument("invalid SAML configuration limits"));
        }
        xml::parse_x509_pem(&self.idp_certificate_pem)?;
        Ok(())
    }

    pub fn resolved_sp_entity_id(&self, public_origin: &url::Url) -> String {
        self.core.sp_entity_id.clone().unwrap_or_else(|| {
            public_origin.join("auth/saml/metadata").map_or_else(
                |_| {
                    format!(
                        "{}/auth/saml/metadata",
                        public_origin.as_str().trim_end_matches('/')
                    )
                },
                Into::into,
            )
        })
    }
}

impl Authority {
    fn saml_acs_url(&self) -> Result<url::Url> {
        self.config
            .public_origin
            .join("auth/saml/acs")
            .map_err(|_| Error::Unauthorized)
    }

    pub fn saml_metadata(&self) -> Result<String> {
        let sp_id = self.with_external_auth(|ext| {
            let config = ext.saml.as_ref().ok_or(Error::NotFound)?;
            Ok::<_, Error>(config.resolved_sp_entity_id(&self.config.public_origin))
        })?;
        let acs = self.saml_acs_url()?;
        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{}\">\
<md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\
<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>\
<md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{}\" index=\"0\" isDefault=\"true\"/>\
</md:SPSSODescriptor>\
</md:EntityDescriptor>",
            xml::escape_xml_attr(&sp_id),
            xml::escape_xml_attr(acs.as_str())
        ))
    }

    pub async fn saml_start(&self) -> Result<LoginStart> {
        let _permit = self.enter()?;
        let ext = self.active_external_auth();
        let config = ext.saml.as_ref().ok_or(Error::Unauthorized)?;
        let state = crate::random(32)?;
        let request_id = format!("_{state}");
        let browser = crate::random(32)?;
        let binding = URL_SAFE_NO_PAD.encode(self.signature("saml-browser", browser.as_bytes()));
        self.create_counted(
            Kind::Flow,
            format!("{FLOWS}{state}"),
            &Flow {
                nonce: request_id.clone(),
                verifier: String::new(),
                binding,
                expires: crate::now()? + 300,
            },
            self.config.max_flows,
        )
        .await?;
        let issue_instant = crate::http::iso8601(crate::now()?);
        let sp_id = config.resolved_sp_entity_id(&self.config.public_origin);
        let acs = self.saml_acs_url()?;
        let authn_request = format!(
            "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" \
ID=\"{}\" Version=\"2.0\" IssueInstant=\"{}\" Destination=\"{}\" \
ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
AssertionConsumerServiceURL=\"{}\">\
<saml:Issuer>{}</saml:Issuer>\
</samlp:AuthnRequest>",
            xml::escape_xml_attr(&request_id),
            xml::escape_xml_attr(&issue_instant),
            xml::escape_xml_attr(&config.core.sso_url),
            xml::escape_xml_attr(acs.as_str()),
            xml::escape_xml_text(&sp_id),
        );
        let encoded_req = STANDARD.encode(authn_request.as_bytes());
        let mut redirect =
            url::Url::parse(&config.core.sso_url).map_err(|_| Error::Unauthorized)?;
        redirect
            .query_pairs_mut()
            .append_pair("SAMLRequest", &encoded_req)
            .append_pair("RelayState", &state);
        Ok(LoginStart {
            authorization_url: redirect.into(),
            pending_cookie: browser,
        })
    }

    pub async fn saml_acs(
        &self,
        saml_response_b64: &str,
        relay_state: Option<&str>,
        pending_cookie: &str,
    ) -> Result<crate::ConsoleSession> {
        let _permit = self.enter()?;
        let ext = self.active_external_auth();
        let config = ext.saml.as_ref().ok_or(Error::Unauthorized)?;
        let response_el = decode_saml_response(saml_response_b64, pending_cookie)?;
        let in_response_to = self
            .consume_saml_flow(&response_el, relay_state, pending_cookie)
            .await?;
        let (assertion, issuer) = verify_saml_signature_and_issuer(config, &response_el)?;
        let subject =
            self.validate_saml_conditions_and_subject(config, assertion, &in_response_to)?;
        let (identity, role_arn) =
            self.build_saml_identity(config, &ext, assertion, issuer, subject)?;
        self.create_session(Principal::External { identity, role_arn })
            .await
    }

    async fn consume_saml_flow(
        &self,
        response_el: &xml::Element,
        relay_state: Option<&str>,
        pending_cookie: &str,
    ) -> Result<String> {
        let in_response_to = response_el
            .attr("InResponseTo")
            .ok_or(Error::Unauthorized)?;
        let state = in_response_to
            .strip_prefix('_')
            .ok_or(Error::Unauthorized)?;
        if state.len() != 43 {
            return Err(Error::Unauthorized);
        }
        if let Some(rs) = relay_state
            && !rs.is_empty()
            && rs != state
        {
            return Err(Error::Unauthorized);
        }
        let flow_key = format!("{FLOWS}{state}");
        let (flow, raw_flow) = self
            .json::<Flow>(flow_key.clone())
            .await?
            .ok_or(Error::Unauthorized)?;
        let binding = URL_SAFE_NO_PAD
            .decode(&flow.binding)
            .map_err(|_| Error::Unauthorized)?;
        if flow.expires <= crate::now()?
            || flow.nonce != in_response_to
            || !self.verify_signature("saml-browser", pending_cookie.as_bytes(), &binding)
        {
            return Err(Error::Unauthorized);
        }
        self.delete_counted(Kind::Flow, &flow_key, &raw_flow)
            .await?;
        if let Some(dest) = response_el.attr("Destination")
            && dest != self.saml_acs_url()?.as_str()
        {
            return Err(Error::Unauthorized);
        }
        let status_code = response_el
            .find_local("Status")
            .and_then(|s| s.find_local("StatusCode"))
            .and_then(|sc| sc.attr("Value"))
            .ok_or(Error::Unauthorized)?;
        if status_code != "urn:oasis:names:tc:SAML:2.0:status:Success" {
            return Err(Error::Unauthorized);
        }
        Ok(in_response_to.to_owned())
    }

    fn validate_saml_conditions_and_subject(
        &self,
        config: &SamlConfig,
        assertion: &xml::Element,
        in_response_to: &str,
    ) -> Result<String> {
        let now = crate::now()?;
        let skew = config.clock_skew_secs;
        let conditions = assertion
            .find_local("Conditions")
            .ok_or(Error::Unauthorized)?;
        if let Some(not_before) = conditions.attr("NotBefore") {
            let nb = parse_saml_iso8601(not_before)?;
            if now.saturating_add(skew) < nb {
                return Err(Error::Unauthorized);
            }
        }
        let not_on_or_after = conditions.attr("NotOnOrAfter").ok_or(Error::Unauthorized)?;
        let noa = parse_saml_iso8601(not_on_or_after)?;
        if now >= noa.saturating_add(skew) {
            return Err(Error::Unauthorized);
        }
        let sp_id = config.resolved_sp_entity_id(&self.config.public_origin);
        let audience_ok = conditions
            .children_elements()
            .filter(|el| el.local == "AudienceRestriction")
            .any(|ar| {
                ar.children_elements()
                    .filter(|el| el.local == "Audience")
                    .any(|a| a.text().trim() == sp_id)
            });
        if !audience_ok {
            return Err(Error::Unauthorized);
        }

        let subject_el = assertion.find_local("Subject").ok_or(Error::Unauthorized)?;
        let subject = subject_el
            .find_local("NameID")
            .map(|el| el.text().trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or(Error::Unauthorized)?;
        let acs_url = self.saml_acs_url()?;
        if subject_el.count_children_local("SubjectConfirmation") != 1 {
            return Err(Error::Unauthorized);
        }
        let sc = subject_el
            .find_local("SubjectConfirmation")
            .ok_or(Error::Unauthorized)?;
        if sc.count_children_local("SubjectConfirmationData") != 1 {
            return Err(Error::Unauthorized);
        }
        let scd = sc
            .find_local("SubjectConfirmationData")
            .ok_or(Error::Unauthorized)?;
        let irt = scd.attr("InResponseTo").ok_or(Error::Unauthorized)?;
        if irt != in_response_to {
            return Err(Error::Unauthorized);
        }
        let recipient = scd.attr("Recipient").ok_or(Error::Unauthorized)?;
        if recipient != acs_url.as_str() {
            return Err(Error::Unauthorized);
        }
        let noa_s = scd.attr("NotOnOrAfter").ok_or(Error::Unauthorized)?;
        if now >= parse_saml_iso8601(noa_s)?.saturating_add(skew) {
            return Err(Error::Unauthorized);
        }
        Ok(subject)
    }

    fn build_saml_identity(
        &self,
        config: &SamlConfig,
        ext: &crate::external::ExternalAuthState,
        assertion: &xml::Element,
        issuer: String,
        subject: String,
    ) -> Result<(Identity, String)> {
        let attrs = extract_saml_attributes(assertion);
        let groups = attrs
            .get(&config.core.groups_attribute)
            .cloned()
            .unwrap_or_default();
        let roles = attrs
            .get(&config.core.roles_attribute)
            .cloned()
            .unwrap_or_default();
        let email = attrs
            .get(&config.core.email_attribute)
            .and_then(|v| v.first().cloned());
        let display_name = attrs
            .get(&config.core.name_attribute)
            .and_then(|v| v.first().cloned());

        let mut claims = BTreeMap::new();
        let has_rbac = self.with_rbac(|rbac| {
            let Some(policy) = rbac else {
                return false;
            };
            for scope in policy.scopes() {
                if matches!(scope.as_str(), "groups" | "roles" | "sub") {
                    continue;
                }
                if let Some(values) = attrs.get(scope) {
                    claims.insert(scope.clone(), values.clone());
                } else if scope == "email"
                    && let Some(em) = &email
                {
                    claims.insert(scope.clone(), vec![em.clone()]);
                }
            }
            true
        });
        if let Some((claim, _)) = &ext.admin_claim
            && !matches!(claim.as_str(), "groups" | "roles" | "sub")
            && !claims.contains_key(claim)
            && let Some(values) = attrs.get(claim)
        {
            claims.insert(claim.clone(), values.clone());
        }

        let identity = Identity {
            provider: IdentityProvider::Saml,
            issuer,
            subject,
            email,
            display_name,
            groups,
            roles,
            claims,
        };
        identity.validate()?;
        let admin_match = crate::external::matches_admin_claim(&identity, ext.admin_claim.as_ref());
        if !has_rbac && !admin_match {
            return Err(Error::Unauthorized);
        }
        let role_arn = if has_rbac {
            "saml:rbac".into()
        } else {
            "saml:admin_claim".into()
        };
        Ok((identity, role_arn))
    }
}

fn decode_saml_response(saml_response_b64: &str, pending_cookie: &str) -> Result<xml::Element> {
    if pending_cookie.len() != 43
        || saml_response_b64.is_empty()
        || saml_response_b64.len() > 64 * 1024
    {
        return Err(Error::Unauthorized);
    }
    let cleaned_b64: String = saml_response_b64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let raw_xml = STANDARD
        .decode(cleaned_b64)
        .map_err(|_| Error::Unauthorized)?;
    let xml_str = std::str::from_utf8(&raw_xml).map_err(|_| Error::Unauthorized)?;
    let response_el = xml::parse_xml(xml_str)?;
    if response_el.local != "Response" {
        return Err(Error::Unauthorized);
    }
    Ok(response_el)
}

fn verify_saml_signature_and_issuer<'a>(
    config: &SamlConfig,
    response_el: &'a xml::Element,
) -> Result<(&'a xml::Element, String)> {
    let cert_key = xml::parse_x509_pem(&config.idp_certificate_pem)?;
    if response_el.count_descendants_local("Assertion") != 1 {
        return Err(Error::Unauthorized);
    }
    let assertion = response_el
        .find_local("Assertion")
        .ok_or(Error::Unauthorized)?;
    let assertion_sigs = assertion.count_children_local("Signature");
    let response_sigs = response_el.count_children_local("Signature");
    if assertion_sigs > 1
        || response_sigs > 1
        || response_el.count_descendants_local("Signature") != assertion_sigs + response_sigs
    {
        return Err(Error::Unauthorized);
    }
    let (assertion_signed, response_signed) = if assertion_sigs == 1 {
        xml::verify_signed_element(assertion, &cert_key)?;
        (true, false)
    } else if response_sigs == 1 {
        xml::verify_signed_element(response_el, &cert_key)?;
        (false, true)
    } else {
        return Err(Error::Unauthorized);
    };
    let issuer = match (assertion_signed, response_signed) {
        (true, false) => assertion.find_local("Issuer"),
        (_, true) => assertion
            .find_local("Issuer")
            .or_else(|| response_el.find_local("Issuer")),
        (false, false) => return Err(Error::Unauthorized),
    }
    .map(|el| el.text().trim().to_owned())
    .unwrap_or_default();
    if issuer != config.core.entity_id {
        return Err(Error::Unauthorized);
    }
    Ok((assertion, issuer))
}

fn extract_saml_attributes(assertion: &xml::Element) -> BTreeMap<String, Vec<String>> {
    let mut attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let Some(stmt) = assertion.find_local("AttributeStatement") else {
        return attrs;
    };
    for attr in stmt
        .children_elements()
        .filter(|el| el.local == "Attribute")
    {
        let Some(name) = attr.attr("Name") else {
            continue;
        };
        if name.is_empty() || name.len() > 128 {
            continue;
        }
        let values: Vec<String> = attr
            .children_elements()
            .filter(|v| v.local == "AttributeValue")
            .map(|v| v.text().trim().to_owned())
            .filter(|v| !v.is_empty() && v.len() <= 256)
            .take(64)
            .collect();
        if !values.is_empty() {
            attrs.insert(name.to_owned(), values);
        }
    }
    attrs
}

/// Parse UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ` or fractional seconds / `+00:00`) into unix seconds.
pub(crate) fn parse_saml_iso8601(raw: &str) -> Result<u64> {
    let s = raw.trim();
    let s = s
        .strip_suffix('Z')
        .or_else(|| s.strip_suffix("+00:00"))
        .ok_or(Error::Unauthorized)?;
    let (date_part, time_part) = s.split_once('T').ok_or(Error::Unauthorized)?;
    let time_main = time_part.split('.').next().unwrap_or(time_part);
    let mut d = date_part.split('-');
    let year: i64 = d
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Unauthorized)?;
    let month: i64 = d
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Unauthorized)?;
    let day: i64 = d
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Unauthorized)?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(Error::Unauthorized);
    }
    let mut t = time_main.split(':');
    let hour: i64 = t
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Unauthorized)?;
    let min: i64 = t
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Unauthorized)?;
    let sec: i64 = t
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or(Error::Unauthorized)?;
    if t.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return Err(Error::Unauthorized);
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let total = days * 86400 + hour * 3600 + min * 60 + sec;
    u64::try_from(total).map_err(|_| Error::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saml_config_denies_unknown_fields() {
        let valid = r#"{
            "entity_id": "https://idp.example.test",
            "sso_url": "https://idp.example.test/sso",
            "idp_certificate_pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
        }"#;
        assert!(serde_json::from_str::<SamlConfig>(valid).is_ok());

        let unknown = r#"{
            "entity_id": "https://idp.example.test",
            "sso_url": "https://idp.example.test/sso",
            "idp_certificate_pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "unexpected_field": true
        }"#;
        assert!(serde_json::from_str::<SamlConfig>(unknown).is_err());
    }
}
