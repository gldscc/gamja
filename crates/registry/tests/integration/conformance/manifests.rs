use crate::support::{client::*, *};
#[tokio::test]
async fn manifests_preserve_exact_bytes_and_descriptor_lengths_are_validated() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("native.img"));
    let server = Running::start(&pool, &dir.path().join("spool")).await;
    let config = blob(server.address, "manifests", b"{}").await;
    let layer = blob(server.address, "manifests", b"layer data").await;
    let bytes = manifest(&config, 2, &layer, 10, None);
    let expected = digest(&bytes);
    let put = put_manifest(server.address, "manifests", "Original", &bytes).await;
    assert_eq!(put.status, 201, "{}", String::from_utf8_lossy(&put.body));
    assert_eq!(put.headers["docker-content-digest"], expected);
    for reference in ["Original", expected.as_str()] {
        let get = call(
            server.address,
            "GET",
            &format!("/v2/manifests/manifests/{reference}"),
            &[],
            &[("accept", IMAGE)],
            Some("reader"),
        )
        .await;
        assert_eq!(get.status, 200);
        assert_eq!(get.body, bytes);
        assert_eq!(get.headers["content-type"], IMAGE);
        let head = call(
            server.address,
            "HEAD",
            &format!("/v2/manifests/manifests/{reference}"),
            &[],
            &[],
            Some("reader"),
        )
        .await;
        assert_eq!(head.status, 200);
        assert_eq!(head.headers["content-length"], bytes.len().to_string());
        assert!(head.body.is_empty());
    }
    let bad = manifest(&config, 2, &layer, 999, None);
    let invalid = put_manifest(server.address, "manifests", "wrong-size", &bad).await;
    assert_eq!(invalid.status, 400);
    assert!(
        ["MANIFEST_INVALID", "MANIFEST_BLOB_UNKNOWN", "SIZE_INVALID"]
            .contains(&invalid.error_code().as_str())
    );
    let different = digest(b"different manifest bytes");
    let wrong = put_manifest(server.address, "manifests", &different, &bytes).await;
    assert_eq!(wrong.status, 400);
    assert_eq!(wrong.error_code(), "DIGEST_INVALID");
    server.stop().await;
}
#[tokio::test]
async fn absent_subject_referrers_filter_and_deletion_follow_distribution111() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("native.img"));
    let server = Running::start(&pool, &dir.path().join("spool")).await;
    let config = blob(server.address, "referrers", b"{}").await;
    let layer = blob(server.address, "referrers", b"artifact").await;
    let absent = digest(b"subject deliberately not uploaded");
    let bytes = manifest(&config, 2, &layer, 8, Some(&absent));
    let expected = digest(&bytes);
    let put = put_manifest(server.address, "referrers", "artifact", &bytes).await;
    assert_eq!(put.status, 201, "{}", String::from_utf8_lossy(&put.body));
    assert_eq!(put.headers["oci-subject"], absent);
    let referrers = call(
        server.address,
        "GET",
        &format!("/v2/referrers/referrers/{absent}?artifactType=application%2Fvnd.gamja.test"),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(referrers.status, 200);
    assert_eq!(
        referrers.headers["content-type"],
        "application/vnd.oci.image.index.v1+json"
    );
    assert_eq!(referrers.headers["oci-filters-applied"], "artifactType");
    let index = referrers.json();
    assert_eq!(index["manifests"][0]["digest"], expected);
    assert_eq!(
        index["manifests"][0]["artifactType"],
        "application/vnd.gamja.test"
    );
    let empty = call(
        server.address,
        "GET",
        &format!("/v2/empty-repository/referrers/{absent}"),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(empty.status, 200);
    assert!(empty.json()["manifests"].as_array().unwrap().is_empty());
    assert_eq!(
        call(
            server.address,
            "GET",
            "/v2/referrers/referrers/not-a-digest",
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        400
    );
    assert_eq!(
        call(
            server.address,
            "DELETE",
            &format!("/v2/referrers/manifests/{expected}"),
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        202
    );
    let empty = call(
        server.address,
        "GET",
        &format!("/v2/referrers/referrers/{absent}"),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert!(empty.json()["manifests"].as_array().unwrap().is_empty());
    server.stop().await;
}
#[tokio::test]
async fn tag_pages_are_exclusive_case_insensitive_and_zero_has_no_link() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("native.img"));
    let server = Running::start(&pool, &dir.path().join("spool")).await;
    let config = blob(server.address, "tags", b"{}").await;
    let layer = blob(server.address, "tags", b"layer").await;
    let bytes = manifest(&config, 2, &layer, 5, None);
    for tag in ["zeta", "Bravo", "alpha"] {
        assert_eq!(
            put_manifest(server.address, "tags", tag, &bytes)
                .await
                .status,
            201
        );
    }
    let zero = call(
        server.address,
        "GET",
        "/v2/tags/tags/list?n=0",
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(zero.status, 200);
    assert!(zero.json()["tags"].as_array().unwrap().is_empty());
    assert!(!zero.headers.contains_key("link"));
    let first = call(
        server.address,
        "GET",
        "/v2/tags/tags/list?n=2",
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(first.json()["tags"], serde_json::json!(["alpha", "Bravo"]));
    let link = first.headers["link"].to_str().unwrap();
    assert!(link.contains("rel=\"next\""));
    let target = link.split('<').nth(1).unwrap().split('>').next().unwrap();
    let second = call(
        server.address,
        "GET",
        &path(target),
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(second.json()["tags"], serde_json::json!(["zeta"]));
    let last = call(
        server.address,
        "GET",
        "/v2/tags/tags/list?last=Bravo",
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(last.json()["tags"], serde_json::json!(["zeta"]));
    server.stop().await;
}
#[tokio::test]
async fn digest_delete_invalidates_more_than_one_state_batch_of_tags_but_tag_delete_keeps_digest() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("native.img"));
    let server = Running::start(&pool, &dir.path().join("spool")).await;
    let config = blob(server.address, "delete", b"{}").await;
    let layer = blob(server.address, "delete", b"layer").await;
    let bytes = manifest(&config, 2, &layer, 5, None);
    let expected = digest(&bytes);
    for n in 0..40 {
        assert_eq!(
            put_manifest(server.address, "delete", &format!("tag-{n:02}"), &bytes)
                .await
                .status,
            201
        );
    }
    assert_eq!(
        call(
            server.address,
            "DELETE",
            "/v2/delete/manifests/tag-00",
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        202
    );
    assert_eq!(
        call(
            server.address,
            "HEAD",
            &format!("/v2/delete/manifests/{expected}"),
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        200
    );
    assert_eq!(
        call(
            server.address,
            "DELETE",
            &format!("/v2/delete/manifests/{expected}"),
            &[],
            &[],
            Some("writer")
        )
        .await
        .status,
        202
    );
    for reference in ["tag-01", "tag-39", expected.as_str()] {
        assert_eq!(
            call(
                server.address,
                "GET",
                &format!("/v2/delete/manifests/{reference}"),
                &[],
                &[],
                Some("reader")
            )
            .await
            .status,
            404
        );
    }
    // Re-uploading identical digest bytes must not resurrect deleted historical tag pointers.
    assert_eq!(
        put_manifest(server.address, "delete", &expected, &bytes)
            .await
            .status,
        201
    );
    assert_eq!(
        call(
            server.address,
            "HEAD",
            &format!("/v2/delete/manifests/{expected}"),
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        200
    );
    assert_eq!(
        call(
            server.address,
            "HEAD",
            "/v2/delete/manifests/tag-39",
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        404
    );
    server.stop().await;
}

#[tokio::test]
async fn shallow_extensions_stream_past_parser_but_descriptor_count_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let pool = pool(&dir.path().join("native.img"));
    let server = Running::start(&pool, &dir.path().join("spool")).await;
    let config = blob(server.address, "limits", b"{}").await;
    let layer = blob(server.address, "limits", b"layer").await;
    let base = manifest(&config, 2, &layer, 5, None);
    let mut value: serde_json::Value = serde_json::from_slice(&base).unwrap();
    // This flat unknown extension previously amplifies dramatically if retained as Value nodes.
    value["futureExtension"] = serde_json::Value::Array(vec![serde_json::json!(0); 100_000]);
    let bytes = serde_json::to_vec(&value).unwrap();
    let accepted = put_manifest(server.address, "limits", "extension", &bytes).await;
    assert_eq!(
        accepted.status,
        201,
        "{}",
        String::from_utf8_lossy(&accepted.body)
    );
    let fetched = call(
        server.address,
        "GET",
        "/v2/limits/manifests/extension",
        &[],
        &[],
        Some("reader"),
    )
    .await;
    assert_eq!(fetched.body, bytes);
    value.as_object_mut().unwrap().remove("futureExtension");
    let descriptor = value["layers"][0].clone();
    value["layers"] = serde_json::Value::Array(vec![descriptor; 4097]);
    let rejected = put_manifest(
        server.address,
        "limits",
        "too-many",
        &serde_json::to_vec(&value).unwrap(),
    )
    .await;
    assert!([400, 413].contains(&rejected.status));
    assert_eq!(
        call(
            server.address,
            "HEAD",
            "/v2/limits/manifests/too-many",
            &[],
            &[],
            Some("reader")
        )
        .await
        .status,
        404
    );
    server.stop().await;
}
