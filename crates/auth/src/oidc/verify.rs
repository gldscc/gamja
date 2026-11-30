use crate::{Authority, identity::Identity};
use jsonwebtoken::Validation;
use model::{Error, Result, RwLockExt};
use serde::Deserialize;

#[derive(Deserialize)]
struct Claims {
    #[serde(flatten)]
    extra: std::collections::BTreeMap<String, serde_json::Value>,
    iss: String,
    sub: String,
    aud: Audience,
    exp: u64,
    iat: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    roles: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn values(&self) -> &[String] {
        match self {
            Self::One(value) => std::slice::from_ref(value),
            Self::Many(values) => values,
        }
    }
}

impl Authority {
    pub(crate) async fn verify_external(
        &self,
        token: &str,
        nonce: Option<&str>,
    ) -> Result<(Identity, u64)> {
        let ext = self.active_external_auth();
        let config = ext.oidc.as_ref().ok_or(Error::Unauthorized)?;
        if token.is_empty() || token.len() > 16 * 1024 {
            return Err(Error::Unauthorized);
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| Error::Unauthorized)?;
        if !config.allowed_algorithms.contains(&header.alg)
            || header.crit.is_some()
            || header
                .typ
                .as_deref()
                .is_some_and(|typ| !matches!(typ, "JWT" | "application/jwt"))
        {
            return Err(Error::Unauthorized);
        }
        let kid = header
            .kid
            .as_deref()
            .filter(|kid| !kid.is_empty() && kid.len() <= 128)
            .ok_or(Error::Unauthorized)?;
        let key = self
            .oidc_client
            .key(config, self.config.allow_insecure_loopback, kid, header.alg)
            .await?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = config.allowed_algorithms.clone();
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_issuer(&[&config.issuer]);
        validation.set_audience(&[&config.client_id]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let token = token.to_owned();
        let permit = self
            .jwt_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("JWT workers busy".into()))?;
        let claims = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            jsonwebtoken::decode::<Claims>(&token, &key, &validation)
                .map(|data| data.claims)
                .map_err(|_| Error::Unauthorized)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("JWT worker failed".into()))??;
        let now = crate::now()?;
        let audiences = claims.aud.values();
        if claims.exp <= now
            || claims.iat > now
            || claims.exp <= claims.iat
            || claims.exp - claims.iat > 86400
            || claims.nbf.is_some_and(|nbf| nbf > now)
            || audiences.is_empty()
            || audiences.len() > 8
            || audiences.iter().any(|aud| aud.len() > 256)
            || !audiences.contains(&config.client_id)
            || claims
                .azp
                .as_deref()
                .is_some_and(|azp| azp != config.client_id)
            || (audiences.len() > 1 && claims.azp.as_deref() != Some(&config.client_id))
            || nonce.is_some_and(|expected| claims.nonce.as_deref() != Some(expected))
        {
            return Err(Error::Unauthorized);
        }
        let mut captured = self
            .active_rbac()
            .as_ref()
            .map(|p| p.capture(&claims.extra))
            .transpose()?
            .unwrap_or_default();
        if let Some((claim, _)) = &ext.admin_claim
            && !matches!(claim.as_str(), "groups" | "roles" | "sub" | "email")
            && !captured.contains_key(claim)
            && let Some(val) = claims.extra.get(claim)
        {
            let vals = match val {
                serde_json::Value::String(s) => vec![s.clone()],
                serde_json::Value::Array(arr) => arr
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .take(64)
                    .collect(),
                _ => Vec::new(),
            };
            if !vals.is_empty() {
                captured.insert(claim.clone(), vals);
            }
        }
        let email = (claims.extra.get("email_verified") == Some(&serde_json::Value::Bool(true)))
            .then(|| {
                claims
                    .extra
                    .get("email")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .flatten();
        let display_name = claims
            .extra
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let identity = Identity {
            provider: crate::identity::IdentityProvider::Oidc,
            claims: captured,
            issuer: claims.iss,
            subject: claims.sub,
            email,
            display_name,
            groups: claims.groups,
            roles: claims.roles,
        };
        identity.validate()?;
        Ok((identity, claims.exp))
    }

    pub async fn verify_identity(&self, token: &str) -> Result<Identity> {
        let _permit = self.enter()?;
        Ok(self.verify_external(token, None).await?.0)
    }

    pub async fn jwks_cache_stats(&self) -> (usize, usize) {
        let cache = self.oidc_client.keys.read_or_recover();
        (cache.entries.len(), cache.bytes)
    }
}
