//! HTTP KMS client adapter for S3 `SSE-KMS` (`aws:kms`), delegating
//! `TrentService.GenerateDataKey` and `TrentService.Decrypt` to `gamja-id` via
//! the shared cluster mTLS `ClusterHttpClient` with AWS SigV4 (`service = "kms"`).

use crate::config::KmsSettings;
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use base64::{Engine, engine::general_purpose::STANDARD};
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use model::{
    Error, Result,
    time::{format_amz_date_utc, now_secs},
};
use s3::{GeneratedDataKey, SseKmsPort};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};
use transport::http_client::{Bytes, HttpRequest, Method, parse_http_url};
use zeroize::Zeroizing;

const DEFAULT_KMS_REGION: &str = "us-east-1";
const DEFAULT_KMS_KEY_ID: &str = "alias/gamja/s3";
const KMS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct HttpSseKmsAdapter {
    client: ClusterHttpClient,
    endpoint: String,
    host_header: String,
    region: String,
    default_key_id: String,
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
}

impl HttpSseKmsAdapter {
    pub fn from_settings(cfg: &KmsSettings, tls: Option<ClusterTlsSlot>) -> Result<Option<Self>> {
        let Some(raw_ep) = cfg
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let parsed = parse_http_url(raw_ep)?;
        let ak = cfg
            .access_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::InvalidArgument(
                    "GAMJA_KMS_ACCESS_KEY_ID (or [kms].access_key_id) is required when KMS endpoint is set".into(),
                )
            })?;
        let sk = cfg
            .secret_access_key
            .as_ref()
            .map(|s| s.expose_secret().trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::InvalidArgument(
                    "GAMJA_KMS_SECRET_ACCESS_KEY (or [kms].secret_access_key) is required when KMS endpoint is set".into(),
                )
            })?;
        let client = ClusterHttpClient::new(
            tls,
            ClusterHttpClientConfig {
                request_timeout: KMS_REQUEST_TIMEOUT,
                max_response_bytes: 2 * 1024 * 1024,
                ..ClusterHttpClientConfig::default()
            },
        );
        let probe: http::Uri = format!("{}/", parsed.origin)
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid KMS endpoint".into()))?;
        client.check_endpoint(&probe)?;
        let region = cfg
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_KMS_REGION)
            .to_owned();
        let default_key_id = cfg
            .default_key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_KMS_KEY_ID)
            .to_owned();
        Ok(Some(Self {
            client,
            endpoint: parsed.origin,
            host_header: parsed.authority,
            region,
            default_key_id,
            access_key_id: ak.to_owned(),
            secret_access_key: Zeroizing::new(sk),
            session_token: cfg
                .session_token
                .as_ref()
                .map(|s| Zeroizing::new(s.expose_secret().to_owned())),
        }))
    }

    async fn call_kms(&self, op: &str, payload: &Value) -> Result<Value> {
        let body_bytes = serde_json::to_vec(payload).map_err(Error::backend)?;
        let target = format!("TrentService.{op}");
        let amz_date = format_amz_date_utc(now_secs());
        let body_hash = sha256_hex(&body_bytes);

        let mut signed_headers: Vec<(&str, &str)> = vec![
            ("host", &self.host_header),
            ("x-amz-date", &amz_date),
            ("x-amz-target", &target),
        ];
        if let Some(tok) = &self.session_token {
            signed_headers.push(("x-amz-security-token", tok.as_str()));
        }

        let auth_hdr = sign_v4(
            SigV4Credentials {
                access_key: &self.access_key_id,
                secret_key: self.secret_access_key.as_str(),
                region: &self.region,
                service: "kms",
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
            .timeout(KMS_REQUEST_TIMEOUT)
            .header("host", &self.host_header)?
            .header("x-amz-date", &amz_date)?
            .header("x-amz-target", &target)?
            .header("x-amz-content-sha256", &body_hash)?
            .header("content-type", "application/x-amz-json-1.1")?
            .header("authorization", &auth_hdr)?;
        if let Some(tok) = &self.session_token {
            req = req.header("x-amz-security-token", tok.as_str())?;
        }

        let resp = self.client.send_signed(req).await?;
        let status = resp.status.as_u16();
        let val: Value = serde_json::from_slice(&resp.body)
            .map_err(|_| Error::backend_message("invalid JSON response from gamja-id KMS"))?;
        if (200..300).contains(&status) {
            return Ok(val);
        }
        if status == 401 || status == 403 {
            return Err(Error::Unauthorized);
        }
        if status == 404 {
            return Err(Error::NotFound);
        }
        let msg = val
            .get("message")
            .or_else(|| val.get("Message"))
            .and_then(Value::as_str)
            .unwrap_or("KMS request failed");
        Err(Error::backend_message(format!("KMS HTTP {status}: {msg}")))
    }
}

#[async_trait::async_trait]
impl SseKmsPort for HttpSseKmsAdapter {
    async fn generate_data_key(
        &self,
        key_id: Option<&str>,
        context: &BTreeMap<String, String>,
    ) -> Result<GeneratedDataKey> {
        let mut req = json!({
            "KeyId": key_id.unwrap_or(&self.default_key_id),
            "KeySpec": "AES_256",
            "NumberOfBytes": 32,
        });
        if !context.is_empty() {
            req["EncryptionContext"] = json!(context);
        }
        let resp = self.call_kms("GenerateDataKey", &req).await?;
        let resolved_kid = resp
            .get("KeyId")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::backend_message("KMS GenerateDataKey missing KeyId"))?
            .to_owned();
        let pt_b64 = resp
            .get("Plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::backend_message("KMS GenerateDataKey missing Plaintext"))?;
        let blob_b64 = resp
            .get("CiphertextBlob")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::backend_message("KMS GenerateDataKey missing CiphertextBlob"))?;
        let plaintext = Zeroizing::new(
            STANDARD
                .decode(pt_b64.as_bytes())
                .map_err(|_| Error::backend_message("invalid base64 Plaintext from KMS"))?,
        );
        let ciphertext_blob = STANDARD
            .decode(blob_b64.as_bytes())
            .map_err(|_| Error::backend_message("invalid base64 CiphertextBlob from KMS"))?;
        Ok(GeneratedDataKey {
            key_id: resolved_kid,
            plaintext,
            ciphertext_blob,
        })
    }

    async fn decrypt(
        &self,
        key_id: Option<&str>,
        ciphertext_blob: &[u8],
        context: &BTreeMap<String, String>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut req = json!({
            "CiphertextBlob": STANDARD.encode(ciphertext_blob),
        });
        if let Some(kid) = key_id {
            req["KeyId"] = Value::String(kid.to_owned());
        }
        if !context.is_empty() {
            req["EncryptionContext"] = json!(context);
        }
        let resp = self.call_kms("Decrypt", &req).await?;
        let pt_b64 = resp
            .get("Plaintext")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::backend_message("KMS Decrypt missing Plaintext"))?;
        let plaintext = Zeroizing::new(
            STANDARD
                .decode(pt_b64.as_bytes())
                .map_err(|_| Error::backend_message("invalid base64 Plaintext from KMS"))?,
        );
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::SecretString;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn http_sse_kms_adapter_signs_and_roundtrips_trent_service() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let srv = tokio::spawn(async move {
            for expected_op in ["TrentService.GenerateDataKey", "TrentService.Decrypt"] {
                let (mut sock, _) = streaming::net::accept_resilient(&listener).await;
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.expect("read");
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(
                    req.contains(expected_op),
                    "missing {expected_op} in:\n{req}"
                );
                assert!(
                    req.to_ascii_lowercase().contains("/kms/aws4_request"),
                    "sigv4 scope not kms:\n{req}"
                );
                let dek = STANDARD.encode([0x7au8; 32]);
                let edek = STANDARD.encode([0x55u8; 40]);
                let resp_json = if expected_op.ends_with("GenerateDataKey") {
                    json!({ "KeyId": "arn:gamja:kms:us-east-1:0001:key/k1", "Plaintext": dek, "CiphertextBlob": edek })
                } else {
                    json!({ "KeyId": "arn:gamja:kms:us-east-1:0001:key/k1", "Plaintext": dek, "EncryptionAlgorithm": "SYMMETRIC_DEFAULT" })
                };
                let body = resp_json.to_string();
                let wire = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(wire.as_bytes()).await.expect("write");
            }
        });

        let settings = KmsSettings {
            endpoint: Some(format!("http://127.0.0.1:{port}")),
            region: Some("us-east-1".into()),
            default_key_id: Some("alias/gamja/s3".into()),
            access_key_id: Some("AKIA_KMS_TEST".into()),
            secret_access_key: Some(SecretString::new("secret-kms-key")),
            session_token: None,
        };
        let adapter = HttpSseKmsAdapter::from_settings(&settings, None)
            .expect("from_settings")
            .expect("some adapter");
        let ctx = BTreeMap::from([("bucket".into(), "b1".into())]);
        let dk = adapter.generate_data_key(None, &ctx).await.expect("gdk");
        assert_eq!(dk.plaintext.as_slice(), &[0x7au8; 32]);
        let pt = adapter
            .decrypt(Some(&dk.key_id), &dk.ciphertext_blob, &ctx)
            .await
            .expect("dec");
        assert_eq!(pt.as_slice(), &[0x7au8; 32]);
        srv.await.expect("srv join");
    }
}
