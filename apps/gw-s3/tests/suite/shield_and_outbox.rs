use super::*;
use crate::outbox::{CompositeOutboxSink, EVENT_OBJECT_DELETE, EVENT_OBJECT_PUT, OutboxSink};
use contracts::{
    auto_rag::{AutoRagEventKind, AutoRagObjectEvent},
    events::data_plane_events,
    security_shield::QuarantinedPrincipal,
};
use std::time::Instant;

async fn wait_delivered(h: &Harness, n: u64) {
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while h.gw.outbox_stats().delivered_total < n && tokio::time::Instant::now() < dl {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn s3_gateway_emits_outbox_cloudevents_propagates_principal_and_never_blocks_on_slow_sink()
-> Result<()> {
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    let body = b"# Gamja Auto-RAG Guide\n\nZero-ms S3 outbox event emission.";
    assert_eq!(
        h.call(
            "PUT",
            "/demo/docs/guide.md",
            "",
            body,
            &[("content-type", "text/markdown")]
        )
        .await
        .status,
        200
    );
    assert_eq!(
        h.call(
            "PUT",
            "/demo/docs/copy.md",
            "",
            b"",
            &[(contracts::headers::amz::COPY_SOURCE, "/demo/docs/guide.md")]
        )
        .await
        .status,
        200
    );

    let init = h
        .call("POST", "/demo/docs/multi.md", "uploads=", b"", &[])
        .await;
    assert_eq!(init.status, 200);
    let uid = xml_tag(init.text().unwrap(), "UploadId").to_owned();
    let part = h
        .call(
            "PUT",
            "/demo/docs/multi.md",
            &format!("partNumber=1&uploadId={uid}"),
            b"Multipart chunk.",
            &[],
        )
        .await;
    assert_eq!(part.status, 200);
    let etag = part.headers["etag"].to_str().unwrap().to_owned();
    let xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{etag}</ETag></Part></CompleteMultipartUpload>"
    );
    assert_eq!(
        h.call(
            "POST",
            "/demo/docs/multi.md",
            &format!("uploadId={uid}"),
            xml.as_bytes(),
            &[]
        )
        .await
        .status,
        200
    );
    assert_eq!(h.del_status("/demo/docs/guide.md").await, 204);

    wait_delivered(&h, 4).await;
    let events = h.outbox.events();
    let got: Vec<_> = events
        .iter()
        .map(|e| {
            let p = AutoRagObjectEvent::from_cloud_event(e, None).unwrap();
            (e.event_type.as_str(), p.kind, p.bucket, p.object_key)
        })
        .collect();
    assert_eq!(
        (EVENT_OBJECT_PUT, EVENT_OBJECT_DELETE),
        (
            data_plane_events::OBJECT_CREATED,
            data_plane_events::OBJECT_DELETED
        )
    );
    assert_eq!(
        got,
        vec![
            (
                EVENT_OBJECT_PUT,
                AutoRagEventKind::Put,
                "demo".into(),
                "docs/guide.md".into()
            ),
            (
                EVENT_OBJECT_PUT,
                AutoRagEventKind::Put,
                "demo".into(),
                "docs/copy.md".into()
            ),
            (
                EVENT_OBJECT_PUT,
                AutoRagEventKind::Put,
                "demo".into(),
                "docs/multi.md".into()
            ),
            (
                EVENT_OBJECT_DELETE,
                AutoRagEventKind::Delete,
                "demo".into(),
                "docs/guide.md".into()
            ),
        ]
    );
    // Verified caller principal must propagate via x-gamja-principal over mTLS :7000 on every write/delete.
    let seen_principals = h.objects.recorded();
    assert!(seen_principals.len() >= 4);
    assert!(
        seen_principals
            .iter()
            .all(|p| p.as_deref() == Some(h.principal.as_str())),
        "expected every :7000 object op to carry verified principal {}, got {seen_principals:?}",
        h.principal
    );
    let st = h.gw.outbox_stats();
    assert_eq!(
        (st.enqueued_total, st.delivered_total, st.dropped_full_total),
        (4, 4, 0)
    );
    h.shutdown().await?;

    let h = Harness::start(&["demo"], Duration::from_millis(400), |_| {}).await?;
    let t0 = Instant::now();
    for i in 0..5 {
        h.put_ok(
            &format!("/demo/docs/item-{i}.txt"),
            format!("fast {i}").as_bytes(),
        )
        .await;
    }
    assert!(t0.elapsed() < Duration::from_millis(350) && h.gw.outbox_stats().enqueued_total == 5);
    h.shutdown().await
}

#[tokio::test]
async fn gateway_quarantine_sync_blocks_writes_403_and_composite_outbox_fans_out() -> Result<()> {
    // 1. Quarantine sync blocks writes with 403 and unquarantine restores 200.
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    h.put_ok("/demo/docs/pre.txt", b"allowed").await;

    let q_item = QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: h.principal.clone(),
            reason: "ransomware".into(),
            worm_lock_id: Some("worm-1".into()),
        },
        incident_id: "inc-gw-1".into(),
        quarantined_at_ms: 1_700_000_200,
        quarantined_by: "gamja-shield".into(),
    };
    h.set_quarantine(&q_item)?;
    h.gw.sync_quarantine_now()?;
    assert!(
        h.gw.is_quarantined(&h.principal)
            && h.put_status("/demo/docs/blocked.txt", b"no").await == 403
    );
    assert!(
        h.gw.unquarantine_principal(&h.principal).is_some()
            && h.put_status("/demo/docs/restored.txt", b"ok").await == 200
    );
    h.shutdown().await?;

    // 2. CompositeOutboxSink fans out canonical `object.created` to multiple sinks independently.
    #[derive(Default)]
    struct RecordingSink(Mutex<Vec<String>>);
    #[async_trait::async_trait]
    impl OutboxSink for RecordingSink {
        async fn emit(&self, event: &CloudEvent) -> Result<()> {
            self.0.lock().unwrap().push(event.event_type.clone());
            Ok(())
        }
    }
    let s1 = Arc::new(RecordingSink::default());
    let s2 = Arc::new(RecordingSink::default());
    let composite = CompositeOutboxSink::new(vec![s1.clone(), s2.clone()]);
    let evt = CloudEvent::new(
        "evt-composite-1",
        "gamja/gw-s3",
        data_plane_events::OBJECT_CREATED,
        1_700_000_300,
        "demo/doc.txt",
        contracts::events::EventSeverity::Info,
        serde_json::json!({"bucket": "demo", "key": "doc.txt"}),
    );
    composite.emit(&evt).await?;
    assert_eq!(s1.0.lock().unwrap().as_slice(), &["object.created"]);
    assert_eq!(s2.0.lock().unwrap().as_slice(), &["object.created"]);
    Ok(())
}
