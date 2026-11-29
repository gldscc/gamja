use super::*;

const AK: &str = "AKIAEXAMPLE123";
const SK: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const NOW: u64 = 1_700_000_000; // 2023-11-14T22:13:20Z
const AMZ_DATE: &str = "20231114T221320Z";

fn signed_headers(
    service: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    amz_date: &str,
) -> HeaderMap {
    let payload_hash = sha256_hex(body);
    let auth = sign_v4(
        SigV4Credentials {
            access_key: AK,
            secret_key: SK,
            region: "us-east-1",
            service,
        },
        method,
        path,
        query,
        &[
            ("host", "127.0.0.1:8000"),
            ("x-amz-content-sha256", &payload_hash),
            ("x-amz-date", amz_date),
        ],
        amz_date,
        &payload_hash,
    );
    let mut map = HeaderMap::new();
    map.insert("host", "127.0.0.1:8000".parse().unwrap());
    map.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
    map.insert("x-amz-date", amz_date.parse().unwrap());
    map.insert("authorization", auth.parse().unwrap());
    map
}

#[test]
fn verifies_parameterized_services_and_rejects_disallowed_service() {
    let s3_verifier = SigV4Verifier::new("us-east-1", &["s3"], 300);
    let table_verifier = SigV4Verifier::new("us-east-1", &["dynamodb", "gamjavector"], 300);

    let s3_headers = signed_headers(
        "s3",
        "PUT",
        "/bucket/my file.txt",
        "partNumber=1&uploadId=abc",
        b"hello",
        AMZ_DATE,
    );
    let s3_req = SigV4Request {
        method: "PUT",
        path: "/bucket/my file.txt",
        query: "uploadId=abc&partNumber=1",
        headers: &s3_headers,
        body: b"hello",
    };
    let verified = s3_verifier.verify_at(SK, s3_req, NOW).unwrap();
    assert_eq!(verified.access_key, AK);
    assert_eq!(verified.service, "s3");

    let err = table_verifier.verify_at(SK, s3_req, NOW).unwrap_err();
    assert_eq!(err.kind, SigV4ErrorKind::InvalidScope);

    let dynamo_headers = signed_headers(
        "dynamodb",
        "POST",
        "/",
        "",
        br#"{"TableName":"t"}"#,
        AMZ_DATE,
    );
    assert!(
        table_verifier
            .verify_at(
                SK,
                SigV4Request {
                    method: "POST",
                    path: "/",
                    query: "",
                    headers: &dynamo_headers,
                    body: br#"{"TableName":"t"}"#,
                },
                NOW,
            )
            .is_ok()
    );
    let vec_headers = signed_headers(
        "gamjavector",
        "POST",
        "/v1/tables/t/vectors/query",
        "",
        b"{}",
        AMZ_DATE,
    );
    assert!(
        table_verifier
            .verify_at(
                SK,
                SigV4Request {
                    method: "POST",
                    path: "/v1/tables/t/vectors/query",
                    query: "",
                    headers: &vec_headers,
                    body: b"{}",
                },
                NOW,
            )
            .is_ok()
    );
}

#[test]
fn enforces_clock_skew_payload_digest_signed_headers_and_signature() {
    let verifier = SigV4Verifier::new("us-east-1", &["dynamodb"], 300);
    let body = br#"{"TableName":"items"}"#;
    let headers = signed_headers("dynamodb", "POST", "/", "", body, AMZ_DATE);

    // Skew out of bounds
    let skew_err = verifier
        .verify_at(
            SK,
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers,
                body,
            },
            NOW + 301,
        )
        .unwrap_err();
    assert_eq!(skew_err.kind, SigV4ErrorKind::ClockSkewExceeded);

    // Tampered body fails payload digest check
    let body_err = verifier
        .verify_at(
            SK,
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers,
                body: br#"{"TableName":"evil"}"#,
            },
            NOW,
        )
        .unwrap_err();
    assert_eq!(body_err.kind, SigV4ErrorKind::PayloadDigestMismatch);

    // Wrong secret fails constant-time signature check
    let sig_err = verifier
        .verify_at(
            "wrong-secret",
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &headers,
                body,
            },
            NOW,
        )
        .unwrap_err();
    assert_eq!(sig_err.kind, SigV4ErrorKind::SignatureMismatch);

    // Missing host in SignedHeaders rejected
    let mut bad_signed = headers.clone();
    bad_signed.insert(
        "authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={AK}/20231114/us-east-1/dynamodb/aws4_request, SignedHeaders=x-amz-date, Signature={}",
            "00".repeat(32)
        )
        .parse()
        .unwrap(),
    );
    let hdr_err = verifier
        .verify_at(
            SK,
            SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: &bad_signed,
                body,
            },
            NOW,
        )
        .unwrap_err();
    assert_eq!(hdr_err.kind, SigV4ErrorKind::MalformedAuthorization);
}

#[test]
fn canonicalizes_uri_query_and_dates_accurately() {
    assert_eq!(canonical_uri(""), "/");
    assert_eq!(canonical_uri("/"), "/");
    assert_eq!(canonical_uri("/bucket/a b/c%2fd"), "/bucket/a%20b/c%2Fd");
    assert_eq!(
        canonical_query("b=2&a=hello%20world&a=1&flag"),
        "a=1&a=hello%20world&b=2&flag="
    );
    assert_eq!(
        parse_amz_date("20240229T000000Z", "20240229").unwrap(),
        1_709_164_800
    );
    assert!(parse_amz_date("20230229T000000Z", "20230229").is_err());
}

#[test]
fn parse_amz_date_rejects_multibyte_utf8_without_panic() {
    // Each 16-byte UTF-8 input places a multi-byte char across byte slice boundaries.
    for raw in [
        "20231114\u{00e9}12345Z",
        "2023111\u{00e9}T12345Z",
        "20231114T1234\u{00e9}Z",
        "한글날20231114Z",
    ] {
        let err = parse_amz_date(raw, "20231114").unwrap_err();
        assert_eq!(err.kind, SigV4ErrorKind::InvalidDate);
    }
    assert!(parse_amz_date("20231114T221320Z", "2023111\u{00e9}").is_err());
}

#[test]
fn normalize_header_value_collapses_whitespace_without_alloc_regression() {
    assert_eq!(normalize_header_value(""), "");
    assert_eq!(normalize_header_value("   \t\n  "), "");
    assert_eq!(normalize_header_value("single"), "single");
    assert_eq!(
        normalize_header_value("  alpha   beta\t\tgamma\n delta  "),
        "alpha beta gamma delta"
    );
}

#[test]
fn build_string_to_sign_matches_canonical_vector_and_multi_value_headers() {
    let body = b"payload-body";
    let payload_hash = sha256_hex(body);

    let mut headers = HeaderMap::new();
    headers.insert("host", "127.0.0.1:8000".parse().unwrap());
    headers.insert("x-amz-date", AMZ_DATE.parse().unwrap());
    headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
    headers.append("x-custom", "  first   val  ".parse().unwrap());
    headers.append("x-custom", "\tsecond\tval ".parse().unwrap());

    let signed_headers = ["X-Custom", "x-amz-date", "Host", "x-amz-content-sha256"];
    let got = build_string_to_sign(
        SigV4Request {
            method: "PUT",
            path: "/bucket/my file.txt",
            query: "b=2&a=hello%20world&a=1&flag",
            headers: &headers,
            body,
        },
        &signed_headers,
        AMZ_DATE,
        "20231114",
        "us-east-1",
        "s3",
        &payload_hash,
    )
    .unwrap();

    let expected_canonical_request = format!(
        "PUT\n/bucket/my%20file.txt\na=1&a=hello%20world&b=2&flag=\nhost:127.0.0.1:8000\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{AMZ_DATE}\nx-custom:first val,second val\n\nhost;x-amz-content-sha256;x-amz-date;x-custom\n{payload_hash}"
    );
    let expected = format!(
        "{SIGV4_ALGORITHM}\n{AMZ_DATE}\n20231114/us-east-1/s3/aws4_request\n{}",
        sha256_hex(expected_canonical_request.as_bytes())
    );
    assert_eq!(got, expected);

    // Root path + empty query fastpath matches canonical form identically.
    let root_got = build_string_to_sign(
        SigV4Request {
            method: "GET",
            path: "/",
            query: "",
            headers: &headers,
            body: &[],
        },
        &["host", "x-amz-date"],
        AMZ_DATE,
        "20231114",
        "us-east-1",
        "s3",
        &payload_hash,
    )
    .unwrap();
    let root_canonical = format!(
        "GET\n/\n\nhost:127.0.0.1:8000\nx-amz-date:{AMZ_DATE}\n\nhost;x-amz-date\n{payload_hash}"
    );
    let root_expected = format!(
        "{SIGV4_ALGORITHM}\n{AMZ_DATE}\n20231114/us-east-1/s3/aws4_request\n{}",
        sha256_hex(root_canonical.as_bytes())
    );
    assert_eq!(root_got, root_expected);
}
