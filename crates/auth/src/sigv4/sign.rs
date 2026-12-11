//! Header-based SigV4 request signing. The verifier's canonical request and
//! signing-key derivation are the single authority for canonicalization.

use super::{
    SIGV4_ALGORITHM, SigV4Error, SigV4ErrorKind, SigV4Request,
    canonical::{build_string_to_sign, single_header_str},
    derive_signing_key, sha256_hex,
};
use bytes::Bytes;
use contracts::headers::amz;
use http::{
    HeaderMap, HeaderValue, Request,
    header::{AUTHORIZATION, HOST},
};
use model::{crypto::hmac_sha256, time::format_amz_date_utc};
use transport::public_client::{PublicApiError, RequestSigner, credentials::Credentials};

/// Stateless implementation injected into the transport public client.
#[derive(Clone, Copy, Debug, Default)]
pub struct SigV4Signer;

impl RequestSigner for SigV4Signer {
    fn sign(
        &self,
        request: &mut Request<Bytes>,
        credentials: &Credentials,
        region: &str,
        service: &str,
        now_secs: u64,
    ) -> Result<(), PublicApiError> {
        match sign_request(request, credentials, region, service, now_secs) {
            Ok(()) => {
                model::log::debug(
                    "sigv4",
                    "signed public API request",
                    &[
                        model::log::Field::str("service", service),
                        model::log::Field::str("region", region),
                        model::log::Field::str("access_key_id", &credentials.access_key_id),
                    ],
                );
                Ok(())
            }
            Err(error) => {
                model::log::warn(
                    "sigv4",
                    "failed to sign public API request",
                    &[
                        model::log::Field::str("service", service),
                        model::log::Field::str("region", region),
                        model::log::Field::display("error", &error),
                    ],
                );
                Err(PublicApiError::Signing)
            }
        }
    }
}

/// Sign a request in place, replacing all previous signing metadata. For an
/// origin-form URI the caller must supply Host; for an absolute URI it can
/// be derived from the authority. The timestamp is explicit for deterministic
/// signing and verification.
pub fn sign_request(
    request: &mut Request<Bytes>,
    credentials: &Credentials,
    region: &str,
    service: &str,
    now_secs: u64,
) -> Result<(), SigV4Error> {
    credentials.validate(now_secs).map_err(|_| {
        SigV4Error::new(
            SigV4ErrorKind::InvalidScope,
            "invalid or expired signing credentials",
        )
    })?;
    if [&credentials.access_key_id[..], region, service]
        .iter()
        .any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidScope,
            "invalid signing scope",
        ));
    }

    let authority = request
        .uri()
        .authority()
        .map(|authority| authority.as_str().to_owned());
    let existing_host = single_header_str(request.headers(), HOST)?;
    match (existing_host, authority.as_deref()) {
        (Some(host), _) if host.trim().is_empty() => return Err(invalid_header()),
        (Some(host), Some(authority)) if host != authority => return Err(invalid_header()),
        (None, Some(authority)) => put_header(request.headers_mut(), "host", authority, false)?,
        (None, None) => {
            return Err(SigV4Error::new(
                SigV4ErrorKind::MissingSignedHeader,
                "missing Host header",
            ));
        }
        _ => {}
    }
    let amz_date = format_amz_date_utc(now_secs);
    let date = amz_date
        .get(..8)
        .ok_or_else(|| SigV4Error::new(SigV4ErrorKind::InvalidDate, "invalid signing date"))?;
    let payload_hash = sha256_hex(request.body());
    let headers = request.headers_mut();
    headers.remove(AUTHORIZATION);
    headers.remove(amz::SECURITY_TOKEN);
    put_header(headers, amz::DATE, &amz_date, false)?;
    put_header(headers, amz::CONTENT_SHA256, &payload_hash, false)?;
    if let Some(token) = &credentials.session_token {
        put_header(headers, amz::SECURITY_TOKEN, token.expose_secret(), true)?;
    }

    // The content digest is already bound as the final canonical-request
    // field. AWS header signing permits omitting its header from SignedHeaders.
    // Do not sign hop-by-hop headers that HTTP transport may rewrite.
    let mut names: Vec<_> = request
        .headers()
        .keys()
        .map(http::HeaderName::as_str)
        .filter(|name| {
            !matches!(
                *name,
                amz::CONTENT_SHA256
                    | "connection"
                    | "transfer-encoding"
                    | "content-length"
                    | "expect"
                    | "user-agent"
                    | "te"
                    | "trailer"
                    | "upgrade"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "keep-alive"
            )
        })
        .collect();
    names.sort_unstable();
    let string_to_sign = build_string_to_sign(
        SigV4Request {
            method: request.method().as_str(),
            path: request.uri().path(),
            query: request.uri().query().unwrap_or_default(),
            headers: request.headers(),
            body: request.body(),
        },
        &names,
        &amz_date,
        date,
        region,
        service,
        &payload_hash,
    )?;
    let signing_key = derive_signing_key(
        credentials.secret_access_key.expose_secret(),
        date,
        region,
        service,
    );
    let signature = model::hex::encode(&hmac_sha256(&*signing_key, string_to_sign.as_bytes()));
    let authorization = format!(
        "{SIGV4_ALGORITHM} Credential={}/{date}/{region}/{service}/aws4_request, SignedHeaders={}, Signature={signature}",
        credentials.access_key_id,
        names.join(";")
    );
    put_header(request.headers_mut(), "authorization", &authorization, true)
}

fn invalid_header() -> SigV4Error {
    SigV4Error::new(SigV4ErrorKind::InvalidHeader, "invalid signing header")
}

fn put_header(
    headers: &mut HeaderMap,
    name: &'static str,
    value: &str,
    sensitive: bool,
) -> Result<(), SigV4Error> {
    let mut header = HeaderValue::from_str(value).map_err(|_| invalid_header())?;
    header.set_sensitive(sensitive);
    headers.insert(name, header);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sigv4::SigV4Verifier;
    use contracts::SecretString;

    const NOW: u64 = 1_440_938_160;
    const REGION: &str = "us-east-1";
    const SERVICE: &str = "service";

    fn credentials(token: Option<&str>) -> Credentials {
        Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: SecretString::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
            session_token: token.map(SecretString::new),
            expires_at: None,
        }
    }

    fn verify(request: &Request<Bytes>, creds: &Credentials) -> Result<(), SigV4Error> {
        SigV4Verifier::new(REGION, &[SERVICE], 1)
            .verify_at(
                creds.secret_access_key.expose_secret(),
                SigV4Request {
                    method: request.method().as_str(),
                    path: request.uri().path(),
                    query: request.uri().query().unwrap_or_default(),
                    headers: request.headers(),
                    body: request.body(),
                },
                NOW,
            )
            .map(|_| ())
    }

    #[test]
    fn aws_get_vanilla_family() {
        // Public AWS aws-c-auth tests/aws-signing-test-suite/v4 get-vanilla
        // family header-signing fixtures (get-vanilla-query has the same
        // header-signing vector as get-vanilla).
        for (path, expected) in [
            (
                "/",
                "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
            ),
            (
                "/?Param1=value1",
                "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb",
            ),
            (
                "/?Param2=value2&Param1=value1",
                "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
            ),
            (
                "/?Param-3=Value3&Param=Value2&%E1%88%B4=Value1",
                "371d3713e185cc334048618a97f809c9ffe339c62934c032af5a0e595648fcac",
            ),
            (
                "/?-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz=-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197",
            ),
            (
                "/?%E1%88%B4=bar",
                "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04",
            ),
        ] {
            let mut request = Request::builder()
                .uri(path)
                .header(HOST, "example.amazonaws.com")
                .body(Bytes::new())
                .unwrap();
            sign_request(&mut request, &credentials(None), REGION, SERVICE, NOW).unwrap();
            let authorization = request.headers()[AUTHORIZATION].to_str().unwrap();
            assert!(authorization.ends_with(expected), "{authorization}");
            assert!(authorization.contains("SignedHeaders=host;x-amz-date,"));
            verify(&request, &credentials(None)).unwrap();
        }
    }

    #[test]
    fn aws_get_vanilla_session_token() {
        // aws-c-auth get-vanilla-with-session-token (public test fixture).
        let creds = credentials(Some(
            "6e86291e8372ff2a2260956d9b8aae1d763fbf315fa00fa31553b73ebf194267",
        ));
        let mut request = Request::builder()
            .uri("https://example.amazonaws.com/")
            .body(Bytes::new())
            .unwrap();
        sign_request(&mut request, &creds, REGION, SERVICE, NOW).unwrap();
        assert!(
            request.headers()[AUTHORIZATION]
                .to_str()
                .unwrap()
                .ends_with("07ec1639c89043aa0e3e2de82b96708f198cceab042d4a97044c66dd9f74e7f8")
        );
        verify(&request, &creds).unwrap();
    }

    #[test]
    fn signed_round_trip_and_tamper() {
        let creds = credentials(Some("session-token-test-only"));
        for (method, uri, body) in [
            ("GET", "/?z=last&a=first&a=second", Bytes::new()),
            (
                "PUT",
                "https://example.amazonaws.com/%E2%98%83/path",
                Bytes::from_static(b"test body"),
            ),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri(uri)
                .header(HOST, "example.amazonaws.com")
                .header("x-test", "  one   two  ")
                .header("x-test", "three")
                .body(body)
                .unwrap();
            sign_request(&mut request, &creds, REGION, SERVICE, NOW).unwrap();
            verify(&request, &creds).unwrap();
            let log = format!("{creds:?} {request:?}");
            assert!(!log.contains(creds.secret_access_key.expose_secret()));
            assert!(!log.contains(creds.session_token.as_ref().unwrap().expose_secret()));
            let authorization = request.headers()[AUTHORIZATION]
                .to_str()
                .unwrap()
                .to_owned();
            let names = authorization
                .split("SignedHeaders=")
                .nth(1)
                .unwrap()
                .split(',')
                .next()
                .unwrap();
            for name in names.split(';') {
                let mut tampered = request.clone();
                tampered.headers_mut().insert(
                    http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    HeaderValue::from_static("tampered"),
                );
                assert!(verify(&tampered, &creds).is_err(), "tampering with {name}");
            }
            let mut tampered = request.clone();
            *tampered.body_mut() = Bytes::from_static(b"altered");
            assert!(verify(&tampered, &creds).is_err());
            tampered = request.clone();
            tampered.headers_mut().insert(
                amz::CONTENT_SHA256,
                HeaderValue::from_static("UNSIGNED-PAYLOAD"),
            );
            assert!(verify(&tampered, &creds).is_err());
            sign_request(&mut request, &credentials(None), REGION, SERVICE, NOW).unwrap();
            assert!(!request.headers().contains_key(amz::SECURITY_TOKEN));
            verify(&request, &credentials(None)).unwrap();
        }
    }

    #[test]
    fn sigv4_signer_logs_never_expose_secret_material() {
        let capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
        let secret_key = "test-only-sigv4-secret-key-sentinel";
        let session_token = "test-only-sigv4-session-token-sentinel";
        let bad_token = "test-only-invalid-token\r\nleak-sentinel";
        let creds = Credentials {
            access_key_id: "AKIDLOGTEST".to_owned(),
            secret_access_key: SecretString::new(secret_key),
            session_token: Some(SecretString::new(session_token)),
            expires_at: None,
        };

        // 1. Successful signing via RequestSigner::sign.
        let mut ok_req = Request::builder()
            .method("POST")
            .uri("https://example.amazonaws.com/")
            .body(Bytes::from_static(b"payload"))
            .unwrap();
        SigV4Signer
            .sign(&mut ok_req, &creds, REGION, SERVICE, NOW)
            .unwrap();
        verify(&ok_req, &creds).unwrap();

        // 2. Error path: missing Host header on origin-form URI.
        let mut missing_host = Request::builder()
            .method("GET")
            .uri("/missing-host")
            .body(Bytes::new())
            .unwrap();
        assert_eq!(
            SigV4Signer.sign(&mut missing_host, &creds, REGION, SERVICE, NOW),
            Err(PublicApiError::Signing)
        );

        // 3. Error path: invalid session token header bytes must not leak in error logs.
        let bad_creds = Credentials {
            access_key_id: "AKIDLOGTEST".to_owned(),
            secret_access_key: SecretString::new(secret_key),
            session_token: Some(SecretString::new(bad_token)),
            expires_at: None,
        };
        let mut bad_token_req = Request::builder()
            .method("GET")
            .uri("https://example.amazonaws.com/")
            .body(Bytes::new())
            .unwrap();
        assert_eq!(
            SigV4Signer.sign(&mut bad_token_req, &bad_creds, REGION, SERVICE, NOW),
            Err(PublicApiError::Signing)
        );

        let logs = capture.snapshot();
        assert!(logs.contains("signed public API request"), "{logs}");
        assert!(logs.contains("failed to sign public API request"), "{logs}");
        assert!(!logs.contains(secret_key), "secret key leaked in logs");
        assert!(
            !logs.contains(session_token),
            "session token leaked in logs"
        );
        assert!(
            !logs.contains("test-only-invalid-token"),
            "invalid session token leaked in logs"
        );
        assert!(
            !logs.contains("leak-sentinel"),
            "invalid session token suffix leaked in logs"
        );
    }
}
