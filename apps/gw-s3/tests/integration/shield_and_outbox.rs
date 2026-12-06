use super::*;
use contracts::{
    auto_rag::{AutoRagEventKind, AutoRagObjectEvent},
    events::EventSeverity,
    security_shield::{
        QuarantinedPrincipal, RANSOMWARE_EVENT, RansomwareAlertPayload, ShieldPolicy,
    },
};
use gamja_gw_s3::outbox::{EVENT_OBJECT_DELETE, EVENT_OBJECT_PUT};
use std::time::Instant;

fn rnd(len: usize, mut s: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
    while out.len() < len {
        s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = (s ^ (s >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        out.extend_from_slice(&z.to_le_bytes()[..(len - out.len()).min(8)]);
    }
    out
}

fn policy(ops: u32, bytes: u64, ex_p: &[&str], ex_b: &[&str]) -> ShieldPolicy {
    ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: ops,
        min_burst_bytes: bytes,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: ex_p.iter().map(|s| (*s).into()).collect(),
        exempt_buckets: ex_b.iter().map(|s| (*s).into()).collect(),
    }
}

async fn wait_delivered(h: &Harness, n: u64) {
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while h.gw.outbox_stats().delivered_total < n && tokio::time::Instant::now() < dl {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_alert(h: &Harness) -> CloudEvent {
    let dl = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < dl {
        if let Some(e) = h
            .outbox
            .events()
            .into_iter()
            .find(|e| e.event_type == RANSOMWARE_EVENT)
        {
            return e;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("expected ransomware_suspected CloudEvent");
}

fn no_alerts(h: &Harness) {
    assert_eq!(h.gw.shield().suspected_alerts_total(), 0);
    assert!(
        h.outbox
            .events()
            .iter()
            .all(|e| e.event_type != RANSOMWARE_EVENT)
    );
}

#[tokio::test]
async fn s3_gateway_emits_outbox_cloudevents_and_never_blocks_on_slow_sink() -> Result<()> {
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
async fn shield_benign_exemptions_and_ransomware_detection_plus_quarantine_403() -> Result<()> {
    // 1. Benign bursts (Parquet/PNG/backup prefixes/JSON overwrites) & exemptions yield 0 alerts.
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    h.gw.shield()
        .update_policy(policy(8, 128 << 10, &[], &[]))?;
    for i in 0..10u64 {
        let mut pq = b"PAR1".to_vec();
        pq.extend_from_slice(&rnd(32 << 10, i + 1));
        h.put_ok(&format!("/demo/w/p-{i:02}.parquet"), &pq).await;
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&rnd(32 << 10, i + 100));
        h.put_ok(&format!("/demo/i/img-{i:02}.png"), &png).await;
        for v in [1, 2] {
            let b = format!("{{\"version\":{v},\"id\":{i}}}\n").repeat(1024);
            h.put_ok(&format!("/demo/docs/doc-{i:02}.json"), b.as_bytes())
                .await;
        }
    }
    for i in 0..12u64 {
        let p = if i % 2 == 0 {
            format!("/demo/restic/c-{i:02}.bin")
        } else {
            format!("/demo/velero/s-{i:02}.enc")
        };
        h.put_ok(&p, &rnd(32 << 10, 500 + i)).await;
    }
    wait_delivered(&h, 52).await;
    no_alerts(&h);
    let p_id = h.principal.as_str();
    assert!(!h.gw.is_quarantined(p_id));

    let q_item = QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: p_id.into(),
            reason: "ransomware".into(),
            worm_lock_id: Some("worm-1".into()),
        },
        incident_id: "inc-1".into(),
        quarantined_at_ms: 1_700_000_200,
        quarantined_by: "engine".into(),
    };
    h.gw.shield()
        .update_policy(policy(4, 64 << 10, &[p_id], &[]))?;
    h.gw.quarantine_principal(q_item.clone())?;
    for i in 0..6u64 {
        h.put_ok(
            &format!("/demo/docs/ex-{i:02}.locked"),
            &rnd(32 << 10, 1200 + i),
        )
        .await;
    }
    h.gw.shield()
        .update_policy(policy(4, 64 << 10, &[], &["demo"]))?;
    for i in 0..6u64 {
        h.put_ok(
            &format!("/demo/docs/exb-{i:02}.locked"),
            &rnd(32 << 10, 1300 + i),
        )
        .await;
    }
    wait_delivered(&h, 64).await;
    no_alerts(&h);
    h.shutdown().await?;

    // 2. Delete + .locked create chain emits definite alert and quarantine sync blocks 403.
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    h.gw.shield()
        .update_policy(policy(6, 128 << 10, &[], &[]))?;
    for i in 0..6u64 {
        let csv = format!("id,dept,amt\n{i},fin,{}\n", i * 100).repeat(512);
        h.put_ok(&format!("/demo/docs/v-{i:02}.csv"), csv.as_bytes())
            .await;
    }
    for i in 0..6u64 {
        assert!(h.del_status(&format!("/demo/docs/v-{i:02}.csv")).await < 300);
        h.put_ok(
            &format!("/demo/docs/v-{i:02}.csv.locked"),
            &rnd(32 << 10, 1500 + i),
        )
        .await;
    }
    let p = RansomwareAlertPayload::from_cloud_event(&wait_alert(&h).await)?;
    assert_eq!(
        (
            p.delete_ops,
            p.extension_mutated_ops,
            p.has_ransomware_signal()
        ),
        (6, 6, true)
    );
    let mut q_item_2 = q_item;
    q_item_2.target.principal_id = h.principal.clone();
    let q_bytes_2 = serde_json::to_vec(&vec![q_item_2]).unwrap();
    h.shield.save("quarantine_list", &q_bytes_2)?;
    h.gw.sync_quarantine_now()?;
    assert_eq!(h.put_status("/demo/docs/after.txt", b"blocked").await, 403);
    h.shutdown().await?;

    // 3. High-entropy overwrite burst emits Critical alert + broadcast; quarantine 403 -> unquarantine 200.
    let h = Harness::start(&["demo"], Duration::ZERO, |_| {}).await?;
    h.gw.shield()
        .update_policy(policy(8, 128 << 10, &[], &[]))?;
    let mut rx = h.gw.subscribe_outbox();
    for i in 0..8u64 {
        let csv = format!("id,dept,amt\n{i},fin,{}\n", i * 100).repeat(1024);
        h.put_ok(&format!("/demo/docs/l-{i:02}.csv"), csv.as_bytes())
            .await;
    }
    assert_eq!(h.gw.shield().suspected_alerts_total(), 0);
    for i in 0..10u64 {
        h.put_ok(&format!("/demo/docs/l-{i:02}.csv"), &rnd(32 << 10, 900 + i))
            .await;
    }
    let evt = wait_alert(&h).await;
    assert_eq!(evt.severity, EventSeverity::Critical);
    let p = RansomwareAlertPayload::from_cloud_event(&evt)?;
    assert_eq!(
        (p.principal_id.as_str(), p.bucket.as_str()),
        (h.principal.as_str(), "demo")
    );
    assert!(p.burst_ops >= 8 && p.observed_ratio_pct >= 96);
    let mut saw = false;
    while let Ok(Ok(e)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
        if e.event_type == RANSOMWARE_EVENT {
            saw = true;
            break;
        }
    }
    assert!(saw);
    let q_item = QuarantinedPrincipal {
        target: contracts::security_shield::QuarantineTarget {
            principal_id: h.principal.clone(),
            reason: "ransomware".into(),
            worm_lock_id: Some("worm-1".into()),
        },
        incident_id: "inc-2".into(),
        quarantined_at_ms: 1_700_000_300,
        quarantined_by: "engine".into(),
    };
    let q_bytes = serde_json::to_vec(&vec![q_item]).unwrap();
    h.shield.save("quarantine_list", &q_bytes)?;
    h.gw.sync_quarantine_now()?;
    assert!(
        h.gw.is_quarantined(&h.principal)
            && h.put_status("/demo/docs/blocked.txt", b"no").await == 403
    );
    assert!(
        h.gw.unquarantine_principal(&h.principal).is_some()
            && h.put_status("/demo/docs/restored.txt", b"ok").await == 200
    );
    h.shutdown().await
}
