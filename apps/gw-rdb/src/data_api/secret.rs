//! AWS Secrets Manager `secretArn` validation and DB credential resolution for RDS Data API.

use super::error::DataApiError;
use crate::auth::ScramVerifier;
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use contracts::{authz::parse_arn, rdb::RdbPort};
use model::{
    Result,
    time::{format_rfc3339_utc, now_secs},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{future::Future, pin::Pin, time::Duration};
use transport::http_client::{
    Bytes, HttpClient, HttpClientConfig, HttpRequest, Method, TlsMode, parse_http_url,
};
use zeroize::Zeroizing;

const SECRETS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Verified SigV4 caller credentials forwarded to `gamja-id` `secretsmanager.GetSecretValue`.
#[derive(Clone)]
pub struct SecretLookupCreds {
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

/// Database credentials decoded from a Secrets Manager `{ "username", "password" }` payload.
#[derive(Clone)]
pub struct ResolvedDbSecret {
    pub username: String,
    pub password: Zeroizing<String>,
}

/// DIP port resolving a Secrets Manager `secretArn` into database role credentials.
pub trait SecretResolver: Send + Sync {
    fn resolve_db_secret<'a>(
        &'a self,
        secret_arn: &'a str,
        creds: &'a SecretLookupCreds,
    ) -> Pin<
        Box<dyn Future<Output = std::result::Result<ResolvedDbSecret, DataApiError>> + Send + 'a>,
    >;
}

/// Validate that `secretArn` is a non-empty AWS or Gamja Secrets Manager secret ARN.
pub fn validate_secret_arn(secret_arn: Option<&str>) -> std::result::Result<&str, DataApiError> {
    let raw = secret_arn
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DataApiError::bad_request("secretArn is required"))?;
    let arn =
        parse_arn(raw).map_err(|e| DataApiError::bad_request(format!("invalid secretArn: {e}")))?;
    if arn.service != "secretsmanager" {
        return Err(DataApiError::bad_request(
            "secretArn must target service 'secretsmanager'",
        ));
    }
    let name = arn
        .resource
        .strip_prefix("secret:")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            DataApiError::bad_request("secretArn resource must begin with 'secret:<name>'")
        })?;
    if name.chars().any(char::is_whitespace) {
        return Err(DataApiError::bad_request(
            "secretArn secret name must not contain whitespace",
        ));
    }
    Ok(raw)
}

/// Verify resolved `{username, password}` against `_gamja.rdb.roles` and return the DB role name.
pub async fn resolve_and_verify_db_user(
    resolver: Option<&dyn SecretResolver>,
    backend: &dyn RdbPort,
    cluster: &str,
    secret_arn: &str,
    creds: &SecretLookupCreds,
) -> std::result::Result<Option<String>, DataApiError> {
    let Some(resolver) = resolver else {
        return Ok(None);
    };
    let secret = resolver.resolve_db_secret(secret_arn, creds).await?;
    let role = backend
        .get_role_auth_info(cluster, &secret.username)
        .await
        .map_err(|_| DataApiError::access_denied("database role from secretArn does not exist"))?;
    if !role.can_login {
        return Err(DataApiError::access_denied(format!(
            "database role '{}' is not permitted to log in",
            role.role_name
        )));
    }
    if let Some(ref scram_raw) = role.scram_verifier {
        let verifier = ScramVerifier::parse(scram_raw).map_err(|_| {
            DataApiError::access_denied("malformed SCRAM verifier for secretArn role")
        })?;
        if !verifier.verify_cleartext(&secret.password) {
            return Err(DataApiError::access_denied(
                "invalid database credentials in secretArn",
            ));
        }
    }
    Ok(Some(role.role_name))
}

#[derive(Deserialize)]
struct DbSecretPayload {
    username: String,
    password: String,
}

/// HTTP Secrets Manager resolver calling `gamja-id` (`secretsmanager.GetSecretValue`) via `HttpClient`.
#[derive(Clone)]
pub struct HttpSecretsManagerResolver {
    client: HttpClient,
    endpoint: String,
    host_header: String,
    region: String,
}

impl HttpSecretsManagerResolver {
    pub fn new(endpoint_url: &str, region: &str, allow_insecure_http: bool) -> Result<Self> {
        let parsed = parse_http_url(endpoint_url)?;
        let client = HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            https_only: !allow_insecure_http,
            max_response_bytes: 1024 * 1024,
            ..HttpClientConfig::default()
        })?;
        Ok(Self {
            client,
            endpoint: parsed.origin,
            host_header: parsed.authority,
            region: region.to_owned(),
        })
    }

    async fn fetch_secret(
        &self,
        secret_arn: &str,
        creds: &SecretLookupCreds,
    ) -> std::result::Result<ResolvedDbSecret, DataApiError> {
        let body_bytes = serde_json::to_vec(&json!({ "SecretId": secret_arn })).map_err(|e| {
            DataApiError::bad_request(format!("failed to encode secret request: {e}"))
        })?;
        let target = "secretsmanager.GetSecretValue";
        let amz_date = amz_date_now();
        let body_hash = sha256_hex(&body_bytes);

        let mut signed_headers: Vec<(&str, &str)> = vec![
            ("host", &self.host_header),
            ("x-amz-date", &amz_date),
            ("x-amz-target", target),
        ];
        if let Some(tok) = &creds.session_token {
            signed_headers.push(("x-amz-security-token", tok.as_str()));
        }
        let auth_hdr = sign_v4(
            SigV4Credentials {
                access_key: &creds.access_key,
                secret_key: creds.secret_key.as_str(),
                region: &self.region,
                service: "secretsmanager",
            },
            "POST",
            "/",
            "",
            &signed_headers,
            &amz_date,
            &body_hash,
        );

        let mut req = HttpRequest::new(Method::POST, format!("{}/", self.endpoint))
            .body(Bytes::from(body_bytes))
            .timeout(SECRETS_REQUEST_TIMEOUT)
            .header("host", &self.host_header)
            .map_err(|e| DataApiError::bad_request(e.to_string()))?
            .header("x-amz-date", &amz_date)
            .map_err(|e| DataApiError::bad_request(e.to_string()))?
            .header("x-amz-target", target)
            .map_err(|e| DataApiError::bad_request(e.to_string()))?
            .header("x-amz-content-sha256", &body_hash)
            .map_err(|e| DataApiError::bad_request(e.to_string()))?
            .header("content-type", "application/x-amz-json-1.1")
            .map_err(|e| DataApiError::bad_request(e.to_string()))?
            .header("authorization", &auth_hdr)
            .map_err(|e| DataApiError::bad_request(e.to_string()))?;
        if let Some(tok) = &creds.session_token {
            req = req
                .header("x-amz-security-token", tok.as_str())
                .map_err(|e| DataApiError::bad_request(e.to_string()))?;
        }

        let resp = self.client.send(req).await.map_err(|e| {
            DataApiError::access_denied(format!("secretsmanager lookup failed: {e}"))
        })?;
        let status = resp.status.as_u16();
        let val: Value = serde_json::from_slice(&resp.body).map_err(|_| {
            DataApiError::bad_request("invalid JSON response from Secrets Manager endpoint")
        })?;
        if status == 401 || status == 403 {
            return Err(DataApiError::access_denied(
                "Secrets Manager denied GetSecretValue for secretArn",
            ));
        }
        if status == 404 {
            return Err(DataApiError::not_found(format!(
                "secretArn '{secret_arn}' not found"
            )));
        }
        if !(200..300).contains(&status) {
            let msg = val
                .get("message")
                .or_else(|| val.get("Message"))
                .and_then(Value::as_str)
                .unwrap_or("Secrets Manager returned an error");
            return Err(DataApiError::bad_request(msg));
        }

        let secret_str = val
            .get("SecretString")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                DataApiError::bad_request("secretArn payload missing SecretString JSON")
            })?;
        let parsed: DbSecretPayload = serde_json::from_str(secret_str).map_err(|_| {
            DataApiError::bad_request(
                "secretArn SecretString must be JSON with 'username' and 'password'",
            )
        })?;
        if parsed.username.trim().is_empty() || parsed.password.is_empty() {
            return Err(DataApiError::bad_request(
                "secretArn SecretString 'username' and 'password' must be non-empty",
            ));
        }
        Ok(ResolvedDbSecret {
            username: parsed.username,
            password: Zeroizing::new(parsed.password),
        })
    }
}

impl SecretResolver for HttpSecretsManagerResolver {
    fn resolve_db_secret<'a>(
        &'a self,
        secret_arn: &'a str,
        creds: &'a SecretLookupCreds,
    ) -> Pin<
        Box<dyn Future<Output = std::result::Result<ResolvedDbSecret, DataApiError>> + Send + 'a>,
    > {
        Box::pin(async move { self.fetch_secret(secret_arn, creds).await })
    }
}

fn amz_date_now() -> String {
    let rfc = format_rfc3339_utc(now_secs());
    let b = rfc.as_bytes();
    if b.len() >= 20 {
        format!(
            "{}{}{}{}T{}{}{}Z",
            &rfc[0..4],
            &rfc[5..7],
            &rfc[8..10],
            "",
            &rfc[11..13],
            &rfc[14..16],
            &rfc[17..19]
        )
    } else {
        "19700101T000000Z".to_owned()
    }
}
