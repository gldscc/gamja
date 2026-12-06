//! SAML 2.0 Assertion condition/subject validation and identity/attribute extraction.

use super::{SamlConfig, xml};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
};
use model::{Error, Result};
use std::collections::BTreeMap;

impl Authority {
    pub(super) fn validate_saml_conditions_and_subject(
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
        let sp_id = config.resolved_sp_entity_id(&self.config.network.public_origin);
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

    pub(super) fn build_saml_identity(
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
            ..Identity::default()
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
