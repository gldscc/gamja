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

#[test]
fn presign_v4_matches_aws_official_s3_vector_and_handles_sts_sorting_and_encoding() {
    // Official AWS S3 SigV4 query presign test vector.
    let aws_url = presign_v4(SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            service: "s3",
        },
        session_token: None,
        method: "GET",
        endpoint: "https://examplebucket.s3.amazonaws.com",
        path: "/test.txt",
        extra_query: &[],
        extra_headers: &[],
        amz_date: "20130524T000000Z",
        expires_secs: 86_400,
    })
    .unwrap();
    assert_eq!(
        aws_url,
        "https://examplebucket.s3.amazonaws.com/test.txt?\
        X-Amz-Algorithm=AWS4-HMAC-SHA256&\
        X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&\
        X-Amz-Date=20130524T000000Z&\
        X-Amz-Expires=86400&\
        X-Amz-SignedHeaders=host&\
        X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
    );

    // Default :443 port normalizes to identical host & signature.
    let aws_url_443 = presign_v4(SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            service: "s3",
        },
        session_token: None,
        method: "GET",
        endpoint: "https://examplebucket.s3.amazonaws.com:443/",
        path: "/test.txt",
        extra_query: &[],
        extra_headers: &[],
        amz_date: "20130524T000000Z",
        expires_secs: 86_400,
    })
    .unwrap();
    assert_eq!(aws_url_443, aws_url);

    // STS session token + non-default port + special characters + extra query + extra header.
    let sts_url = presign_v4(SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: "GJASTESTKEY123",
            secret_key: SK,
            region: "us-east-1",
            service: "s3",
        },
        session_token: Some("tok+/=123"),
        method: "put",
        endpoint: "http://127.0.0.1:9000",
        path: "/bucket-a/dir/my file+100%.txt",
        extra_query: &[("z-param", "val 1"), ("a-param", "hello/world")],
        extra_headers: &[("Content-Type", "  text/plain ; charset=utf-8  ")],
        amz_date: AMZ_DATE,
        expires_secs: 300,
    })
    .unwrap();
    let parsed = url::Url::parse(&sts_url).unwrap();
    assert_eq!(parsed.path(), "/bucket-a/dir/my%20file%2B100%25.txt");
    let raw_q = parsed.query().unwrap();
    let (signed_q, sig_hex) = raw_q.rsplit_once("&X-Amz-Signature=").unwrap();
    assert_eq!(sig_hex.len(), 64);
    assert!(signed_q.contains("X-Amz-Security-Token=tok%2B%2F%3D123"));
    assert!(signed_q.contains("X-Amz-SignedHeaders=content-type%3Bhost"));
    assert!(signed_q.starts_with(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&\
         X-Amz-Credential=GJASTESTKEY123%2F20231114%2Fus-east-1%2Fs3%2Faws4_request&\
         X-Amz-Date=20231114T221320Z&\
         X-Amz-Expires=300&\
         X-Amz-Security-Token=tok%2B%2F%3D123&\
         X-Amz-SignedHeaders=content-type%3Bhost&\
         a-param=hello%2Fworld&\
         z-param=val%201"
    ));

    // Independently verify signature against AWS SigV4 spec.
    let expected_canon = format!(
        "PUT\n/bucket-a/dir/my%20file%2B100%25.txt\n{signed_q}\n\
         content-type:text/plain ; charset=utf-8\nhost:127.0.0.1:9000\n\n\
         content-type;host\nUNSIGNED-PAYLOAD"
    );
    let expected_sts = format!(
        "AWS4-HMAC-SHA256\n{AMZ_DATE}\n20231114/us-east-1/s3/aws4_request\n{}",
        sha256_hex(expected_canon.as_bytes())
    );
    let k_signing = derive_signing_key(SK, "20231114", "us-east-1", "s3");
    let expected_sig =
        model::hex::encode(&crypto::hmac_sha256(&*k_signing, expected_sts.as_bytes()));
    assert_eq!(sig_hex, expected_sig);

    // IPv6 host + endpoint path prefix.
    let ipv6_url = presign_v4(SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: AK,
            secret_key: SK,
            region: "us-east-1",
            service: "s3",
        },
        session_token: None,
        method: "GET",
        endpoint: "http://[::1]:9000/s3/",
        path: "/bucket-a/obj",
        extra_query: &[],
        extra_headers: &[],
        amz_date: AMZ_DATE,
        expires_secs: 60,
    })
    .unwrap();
    assert!(ipv6_url.starts_with("http://[::1]:9000/s3/bucket-a/obj?"));
}

#[test]
fn format_amz_date_roundtrips_and_presign_v4_rejects_invalid_inputs() {
    for (ts, expected) in [
        (0u64, "19700101T000000Z"),
        (951_782_400, "20000229T000000Z"),
        (1_700_000_000, "20231114T221320Z"),
        (1_709_164_800, "20240229T000000Z"),
        (4_102_444_799, "20991231T235959Z"),
    ] {
        let formatted = format_amz_date(ts);
        assert_eq!(formatted, expected);
        assert_eq!(parse_amz_date(&formatted, &formatted[..8]).unwrap(), ts);
    }

    let base = SigV4PresignRequest {
        credentials: SigV4Credentials {
            access_key: AK,
            secret_key: SK,
            region: "us-east-1",
            service: "s3",
        },
        session_token: None,
        method: "GET",
        endpoint: "https://s3.example.test",
        path: "/bucket/key",
        extra_query: &[],
        extra_headers: &[],
        amz_date: AMZ_DATE,
        expires_secs: 300,
    };

    for bad in [
        SigV4PresignRequest {
            expires_secs: 0,
            ..base
        },
        SigV4PresignRequest {
            expires_secs: MAX_PRESIGN_EXPIRES_SECS + 1,
            ..base
        },
        SigV4PresignRequest {
            amz_date: "20230229T000000Z",
            ..base
        },
        SigV4PresignRequest {
            session_token: Some(""),
            ..base
        },
        SigV4PresignRequest {
            endpoint: "ftp://s3.example.test",
            ..base
        },
        SigV4PresignRequest {
            endpoint: "https://user@s3.example.test",
            ..base
        },
        SigV4PresignRequest {
            endpoint: "https://s3.example.test?foo=bar",
            ..base
        },
        SigV4PresignRequest { method: "", ..base },
        SigV4PresignRequest {
            extra_query: &[("X-Amz-Signature", "deadbeef")],
            ..base
        },
        SigV4PresignRequest {
            extra_headers: &[("bad header", "v")],
            ..base
        },
    ] {
        assert!(presign_v4(bad).is_err());
    }
}
