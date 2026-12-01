use super::*;

const AK: &str = "AKIAEXAMPLE123";
const SK: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const NOW: u64 = 1_700_000_000;
const AMZ_DATE: &str = "20231114T221320Z";

fn signed_headers(svc: &str, method: &str, path: &str, query: &str, body: &[u8]) -> HeaderMap {
    let hash = sha256_hex(body);
    let auth = sign_v4(
        SigV4Credentials {
            access_key: AK,
            secret_key: SK,
            region: "us-east-1",
            service: svc,
        },
        method,
        path,
        query,
        &[
            ("host", "127.0.0.1:8000"),
            ("x-amz-content-sha256", &hash),
            ("x-amz-date", AMZ_DATE),
        ],
        AMZ_DATE,
        &hash,
    );
    let mut map = HeaderMap::new();
    for (k, v) in [
        ("host", "127.0.0.1:8000"),
        ("x-amz-content-sha256", hash.as_str()),
        ("x-amz-date", AMZ_DATE),
        ("authorization", auth.as_str()),
    ] {
        map.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            v.parse().unwrap(),
        );
    }
    map
}

fn req<'a>(
    method: &'a str,
    path: &'a str,
    query: &'a str,
    headers: &'a HeaderMap,
    body: &'a [u8],
) -> SigV4Request<'a> {
    SigV4Request {
        method,
        path,
        query,
        headers,
        body,
    }
}

#[test]
fn verifies_services_and_enforces_skew_digest_headers_and_signature() {
    let s3_v = SigV4Verifier::new("us-east-1", &["s3"], 300);
    let tbl_v = SigV4Verifier::new("us-east-1", &["dynamodb", "gamjavector"], 300);

    let s3_h = signed_headers(
        "s3",
        "PUT",
        "/bucket/my file.txt",
        "partNumber=1&uploadId=abc",
        b"hello",
    );
    let s3_r = req(
        "PUT",
        "/bucket/my file.txt",
        "uploadId=abc&partNumber=1",
        &s3_h,
        b"hello",
    );
    let ok = s3_v.verify_at(SK, s3_r, NOW).unwrap();
    assert_eq!((ok.access_key.as_str(), ok.service.as_str()), (AK, "s3"));
    assert_eq!(
        tbl_v.verify_at(SK, s3_r, NOW).unwrap_err().kind,
        SigV4ErrorKind::InvalidScope
    );

    for (svc, path, body) in [
        ("dynamodb", "/", br#"{"TableName":"t"}"#.as_slice()),
        (
            "gamjavector",
            "/v1/tables/t/vectors/query",
            b"{}".as_slice(),
        ),
    ] {
        let h = signed_headers(svc, "POST", path, "", body);
        assert!(
            tbl_v
                .verify_at(SK, req("POST", path, "", &h, body), NOW)
                .is_ok()
        );
    }

    let body = br#"{"TableName":"items"}"#;
    let h = signed_headers("dynamodb", "POST", "/", "", body);
    let mut bad_signed = h.clone();
    bad_signed.insert(
        "authorization",
        format!("AWS4-HMAC-SHA256 Credential={AK}/20231114/us-east-1/dynamodb/aws4_request, SignedHeaders=x-amz-date, Signature={}", "00".repeat(32))
            .parse()
            .unwrap(),
    );
    for (sk, hdrs, b, ts, expected) in [
        (
            SK,
            &h,
            body.as_slice(),
            NOW + 301,
            SigV4ErrorKind::ClockSkewExceeded,
        ),
        (
            SK,
            &h,
            br#"{"TableName":"evil"}"#.as_slice(),
            NOW,
            SigV4ErrorKind::PayloadDigestMismatch,
        ),
        (
            "wrong-secret",
            &h,
            body.as_slice(),
            NOW,
            SigV4ErrorKind::SignatureMismatch,
        ),
        (
            SK,
            &bad_signed,
            body.as_slice(),
            NOW,
            SigV4ErrorKind::MalformedAuthorization,
        ),
    ] {
        assert_eq!(
            tbl_v
                .verify_at(sk, req("POST", "/", "", hdrs, b), ts)
                .unwrap_err()
                .kind,
            expected
        );
    }
}

#[test]
fn canonicalization_dates_whitespace_and_string_to_sign() {
    assert_eq!(canonical_uri(""), "/");
    assert_eq!(canonical_uri("/bucket/a b/c%2fd"), "/bucket/a%20b/c%2Fd");
    assert_eq!(
        canonical_query("b=2&a=hello%20world&a=1&flag"),
        "a=1&a=hello%20world&b=2&flag="
    );
    assert_eq!(
        parse_amz_date("20240229T000000Z", "20240229").unwrap(),
        1_709_164_800
    );
    for (raw, scope) in [
        ("20230229T000000Z", "20230229"),
        ("20231114\u{00e9}12345Z", "20231114"),
        ("2023111\u{00e9}T12345Z", "20231114"),
        ("20231114T1234\u{00e9}Z", "20231114"),
        ("한글날20231114Z", "20231114"),
        ("20231114T221320Z", "2023111\u{00e9}"),
    ] {
        assert_eq!(
            parse_amz_date(raw, scope).unwrap_err().kind,
            SigV4ErrorKind::InvalidDate
        );
    }
    for (raw, exp) in [
        ("", ""),
        ("   \t\n  ", ""),
        ("single", "single"),
        (
            "  alpha   beta\t\tgamma\n delta  ",
            "alpha beta gamma delta",
        ),
    ] {
        assert_eq!(normalize_header_value(raw), exp);
    }

    let body = b"payload-body";
    let hash = sha256_hex(body);
    let mut h = HeaderMap::new();
    h.insert("host", "127.0.0.1:8000".parse().unwrap());
    h.insert("x-amz-date", AMZ_DATE.parse().unwrap());
    h.insert("x-amz-content-sha256", hash.parse().unwrap());
    h.append("x-custom", "  first   val  ".parse().unwrap());
    h.append("x-custom", "\tsecond\tval ".parse().unwrap());

    let got = build_string_to_sign(
        req(
            "PUT",
            "/bucket/my file.txt",
            "b=2&a=hello%20world&a=1&flag",
            &h,
            body,
        ),
        &["X-Custom", "x-amz-date", "Host", "x-amz-content-sha256"],
        AMZ_DATE,
        "20231114",
        "us-east-1",
        "s3",
        &hash,
    )
    .unwrap();
    let canon = format!(
        "PUT\n/bucket/my%20file.txt\na=1&a=hello%20world&b=2&flag=\nhost:127.0.0.1:8000\nx-amz-content-sha256:{hash}\nx-amz-date:{AMZ_DATE}\nx-custom:first val,second val\n\nhost;x-amz-content-sha256;x-amz-date;x-custom\n{hash}"
    );
    assert_eq!(
        got,
        format!(
            "{SIGV4_ALGORITHM}\n{AMZ_DATE}\n20231114/us-east-1/s3/aws4_request\n{}",
            sha256_hex(canon.as_bytes())
        )
    );

    let root = build_string_to_sign(
        req("GET", "/", "", &h, &[]),
        &["host", "x-amz-date"],
        AMZ_DATE,
        "20231114",
        "us-east-1",
        "s3",
        &hash,
    )
    .unwrap();
    let rcanon =
        format!("GET\n/\n\nhost:127.0.0.1:8000\nx-amz-date:{AMZ_DATE}\n\nhost;x-amz-date\n{hash}");
    assert_eq!(
        root,
        format!(
            "{SIGV4_ALGORITHM}\n{AMZ_DATE}\n20231114/us-east-1/s3/aws4_request\n{}",
            sha256_hex(rcanon.as_bytes())
        )
    );
}
