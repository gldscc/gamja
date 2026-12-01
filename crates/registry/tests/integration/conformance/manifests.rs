use crate::support::*;
use contracts::registry::Registry;

#[tokio::test]
async fn manifests_referrers_tags_deletion_and_console_follow_distribution111() {
    let dir = tempfile::tempdir().unwrap();
    let p = pool(&dir.path().join("native.img"));
    let srv = Running::start(&p, &dir.path().join("spool")).await;

    // 1. Exact bytes, descriptor length validation, digest mismatch, and descriptor cap.
    let cfg = srv.blob("manifests", b"{}").await;
    let layer = srv.blob("manifests", b"layer data").await;
    let bytes = manifest(&cfg, 2, &layer, 10, None);
    let want = digest(&bytes);
    let put = srv.put_manifest("manifests", "Original", &bytes).await;
    assert_eq!(
        (put.status, put.hdr("docker-content-digest")),
        (201, want.as_str())
    );

    for r in ["Original", want.as_str()] {
        let ep = format!("/v2/manifests/manifests/{r}");
        let get = srv
            .req("GET", &ep, &[], &[("accept", IMAGE)], Some("reader"))
            .await;
        assert_eq!(
            (get.status, get.body.as_slice(), get.hdr("content-type")),
            (200, bytes.as_slice(), IMAGE)
        );
        let hd = srv.head(&ep).await;
        assert_eq!(
            (hd.status, hd.hdr("content-length"), hd.body.is_empty()),
            (200, bytes.len().to_string().as_str(), true)
        );
    }

    let inv = srv
        .put_manifest(
            "manifests",
            "wrong-size",
            &manifest(&cfg, 2, &layer, 999, None),
        )
        .await;
    assert_eq!(inv.status, 400);
    assert!(
        ["MANIFEST_INVALID", "MANIFEST_BLOB_UNKNOWN", "SIZE_INVALID"]
            .contains(&inv.error_code().as_str())
    );
    let wrong = srv
        .put_manifest("manifests", &digest(b"different"), &bytes)
        .await;
    assert_eq!(
        (wrong.status, wrong.error_code().as_str()),
        (400, "DIGEST_INVALID")
    );

    let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    v["futureExtension"] = serde_json::Value::Array(vec![serde_json::json!(0); 100_000]);
    let ext = serde_json::to_vec(&v).unwrap();
    assert_eq!(
        srv.put_manifest("manifests", "extension", &ext)
            .await
            .status,
        201
    );
    assert_eq!(srv.get("/v2/manifests/manifests/extension").await.body, ext);

    v.as_object_mut().unwrap().remove("futureExtension");
    v["layers"] = serde_json::Value::Array(vec![v["layers"][0].clone(); 4097]);
    let rej = srv
        .put_manifest("manifests", "too-many", &serde_json::to_vec(&v).unwrap())
        .await;
    assert!([400, 413].contains(&rej.status));
    assert_eq!(
        srv.head("/v2/manifests/manifests/too-many").await.status,
        404
    );

    // 2. Referrers with absent subject, artifactType filter, empty repo, bad digest, and delete.
    let (rcfg, rlay) = (
        srv.blob("referrers", b"{}").await,
        srv.blob("referrers", b"artifact").await,
    );
    let absent = digest(b"subject deliberately not uploaded");
    let rbytes = manifest(&rcfg, 2, &rlay, 8, Some(&absent));
    let rwant = digest(&rbytes);
    let rput = srv.put_manifest("referrers", "artifact", &rbytes).await;
    assert_eq!(
        (rput.status, rput.hdr("oci-subject")),
        (201, absent.as_str())
    );

    let refs = srv
        .get(&format!(
            "/v2/referrers/referrers/{absent}?artifactType=application%2Fvnd.gamja.test"
        ))
        .await;
    assert_eq!(refs.status, 200);
    assert_eq!(
        refs.hdr("content-type"),
        "application/vnd.oci.image.index.v1+json"
    );
    assert_eq!(refs.hdr("oci-filters-applied"), "artifactType");
    let idx = refs.json();
    assert_eq!(idx["manifests"][0]["digest"].as_str(), Some(rwant.as_str()));
    assert_eq!(
        idx["manifests"][0]["artifactType"].as_str(),
        Some("application/vnd.gamja.test")
    );
    let empty = srv
        .get(&format!("/v2/empty-repository/referrers/{absent}"))
        .await;
    assert_eq!(empty.status, 200);
    assert!(empty.json()["manifests"].as_array().unwrap().is_empty());
    assert_eq!(
        srv.get("/v2/referrers/referrers/not-a-digest").await.status,
        400
    );
    assert_eq!(
        srv.del(&format!("/v2/referrers/manifests/{rwant}"))
            .await
            .status,
        202
    );
    assert!(
        srv.get(&format!("/v2/referrers/referrers/{absent}"))
            .await
            .json()["manifests"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 3. Exclusive case-insensitive tag pagination and n=0 without Link header.
    let (tcfg, tlay) = (
        srv.blob("tags", b"{}").await,
        srv.blob("tags", b"layer").await,
    );
    let tbytes = manifest(&tcfg, 2, &tlay, 5, None);
    for t in ["zeta", "Bravo", "alpha"] {
        assert_eq!(srv.put_manifest("tags", t, &tbytes).await.status, 201);
    }
    let zero = srv.get("/v2/tags/tags/list?n=0").await;
    assert_eq!(
        (zero.status, zero.headers.contains_key("link")),
        (200, false)
    );
    assert!(zero.json()["tags"].as_array().unwrap().is_empty());
    let p1 = srv.get("/v2/tags/tags/list?n=2").await;
    assert_eq!(p1.json()["tags"], serde_json::json!(["alpha", "Bravo"]));
    let link = p1.hdr("link");
    assert!(link.contains("rel=\"next\""));
    let next = link.split('<').nth(1).unwrap().split('>').next().unwrap();
    assert_eq!(
        srv.get(&path(next)).await.json()["tags"],
        serde_json::json!(["zeta"])
    );
    assert_eq!(
        srv.get("/v2/tags/tags/list?last=Bravo").await.json()["tags"],
        serde_json::json!(["zeta"])
    );

    // 4. Tag delete keeps digest; digest delete invalidates >1 state batch (40 tags) permanently.
    let (dcfg, dlay) = (
        srv.blob("delete", b"{}").await,
        srv.blob("delete", b"layer").await,
    );
    let dbytes = manifest(&dcfg, 2, &dlay, 5, None);
    let dwant = digest(&dbytes);
    for n in 0..40 {
        assert_eq!(
            srv.put_manifest("delete", &format!("tag-{n:02}"), &dbytes)
                .await
                .status,
            201
        );
    }
    assert_eq!(srv.del("/v2/delete/manifests/tag-00").await.status, 202);
    assert_eq!(
        srv.head(&format!("/v2/delete/manifests/{dwant}"))
            .await
            .status,
        200
    );
    assert_eq!(
        srv.del(&format!("/v2/delete/manifests/{dwant}"))
            .await
            .status,
        202
    );
    for r in ["tag-01", "tag-39", dwant.as_str()] {
        assert_eq!(
            srv.get(&format!("/v2/delete/manifests/{r}")).await.status,
            404
        );
    }
    assert_eq!(
        srv.put_manifest("delete", &dwant, &dbytes).await.status,
        201
    );
    assert_eq!(
        srv.head(&format!("/v2/delete/manifests/{dwant}"))
            .await
            .status,
        200
    );
    assert_eq!(srv.head("/v2/delete/manifests/tag-39").await.status, 404);

    // 5. Console metadata and optimistic-revision deletion share the real distribution state.
    let c = srv.gateway.console();
    for r in ["tenant/a", "tenant/b", "private"] {
        c.create_repository(r).unwrap();
    }
    let first = c.repositories("tenant/", None, 1).unwrap();
    let last = c
        .repositories("tenant/", first.next_cursor.as_deref(), 1)
        .unwrap();
    assert_eq!(
        (&first.items, &last.items, last.next_cursor.is_none()),
        (&vec!["tenant/a".into()], &vec!["tenant/b".into()], true)
    );

    let jcfg = br#"{"architecture":"amd64","os":"linux","created":"2026-11-14T00:00:00Z"}"#;
    let cd = srv.blob("tenant/a", jcfg).await;
    let (l1, l2) = (
        srv.blob("tenant/a", b"layer-one").await,
        srv.blob("tenant/a", b"layer-two").await,
    );
    let (m1, m2) = (
        manifest(&cd, jcfg.len(), &l1, 9, None),
        manifest(&cd, jcfg.len(), &l2, 9, None),
    );
    let (d1, d2) = (digest(&m1), digest(&m2));
    assert_eq!(
        srv.put_manifest("tenant/a", "latest", &m1).await.status,
        201
    );
    let rev1 = c.images("tenant/a", false, None, 20).unwrap().items[0]
        .revision
        .clone();
    let det = c.manifest("tenant/a", "latest").unwrap();
    assert_eq!(
        (det.image.digest.as_str(), det.image_bytes),
        (d1.as_str(), Some(jcfg.len() as u64 + 9))
    );
    assert_eq!(
        (
            det.platforms[0].os.as_str(),
            det.platforms[0].architecture.as_str()
        ),
        ("linux", "amd64")
    );
    assert_eq!(det.manifest_preview.as_bytes(), m1.as_slice());

    assert_eq!(
        srv.put_manifest("tenant/a", "latest", &m2).await.status,
        201
    );
    assert!(matches!(
        c.delete("tenant/a", "latest", &rev1),
        Err(model::Error::Conflict(_))
    ));
    let cur = c.images("tenant/a", false, None, 20).unwrap();
    assert_eq!(cur.items[0].digest, d2);
    c.delete("tenant/a", "latest", &cur.items[0].revision)
        .unwrap();
    assert!(
        c.images("tenant/a", false, None, 20)
            .unwrap()
            .items
            .is_empty()
    );

    let recs = c.images("tenant/a", true, None, 20).unwrap();
    let img = recs.items.into_iter().find(|i| i.digest == d2).unwrap();
    c.delete("tenant/a", &img.reference, &img.revision).unwrap();
    assert_eq!(
        srv.get(&format!("/v2/tenant/a/manifests/{d2}"))
            .await
            .status,
        404
    );
    assert_eq!(
        srv.put_manifest("tenant/a", "latest", &m2).await.status,
        201
    );
    assert!(matches!(
        c.delete("tenant/a", &img.reference, &img.revision),
        Err(model::Error::Conflict(_))
    ));
    srv.stop().await;
    assert!(matches!(
        c.repositories("", None, 20),
        Err(model::Error::NotFound)
    ));
}
