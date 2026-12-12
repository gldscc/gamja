use super::wildcard_match;

#[test]
fn wildcard_match_ascii_and_stars() {
    assert!(wildcard_match("", ""));
    assert!(wildcard_match("*", ""));
    assert!(wildcard_match("***", ""));
    assert!(wildcard_match("*", "anything"));
    assert!(wildcard_match("io.gamja.node.*", "io.gamja.node.degraded"));
    assert!(wildcard_match("*.degraded", "io.gamja.node.degraded"));
    assert!(wildcard_match("*node*", "io.gamja.node.degraded"));
    assert!(wildcard_match("a**b*c", "axxxbyyyc"));
    assert!(wildcard_match("a*b*c", "abc"));

    assert!(!wildcard_match("", "a"));
    assert!(!wildcard_match("io.gamja.node.*", "io.gamja.pool.degraded"));
    assert!(!wildcard_match("*.degraded", "io.gamja.node.healthy"));
    assert!(!wildcard_match("a**b*c", "axxxbyyy"));
    assert!(!wildcard_match("exact", "exact-extra"));
}

#[test]
fn wildcard_match_multibyte_utf8_korean_and_emoji() {
    assert!(wildcard_match("노드-*", "노드-서울-01"));
    assert!(wildcard_match("*-장애-*", "클러스터-장애-발생"));
    assert!(wildcard_match("*한글*", "prefix-한글-suffix"));
    assert!(wildcard_match("alert-🚨-*", "alert-🚨-critical"));
    assert!(wildcard_match("*-🚀", "deploy-🚀"));
    assert!(wildcard_match("노드-*-🚀-*", "노드-42-🚀-완료"));
    assert!(wildcard_match("é*é", "éé"));

    assert!(!wildcard_match("노드-*", "풀-서울-01"));
    assert!(!wildcard_match("*-🚀", "deploy-🛸"));
    assert!(!wildcard_match("한글", "한굴"));
    assert!(!wildcard_match("🚨*", "🚧-warn"));
}

#[test]
fn tenant_scoped_hook_filter_matching_fails_closed() {
    use super::HookEngine;
    use contracts::events::{
        CloudEvent, EventSeverity, HookConfig, HookEventFilter, HookTargetPreset,
        scope_user_hook_id,
    };

    let hook_a_id = scope_user_hook_id("tenant-a", "obj").unwrap();
    let hook_b_id = scope_user_hook_id("tenant-b", "obj").unwrap();
    let mk_evt = |ty: &str, subj: &str, tenant: Option<&str>| {
        let mut e = CloudEvent::new(
            "evt-1",
            "gamja/gw-s3",
            ty,
            1_700_000_000_000,
            subj,
            EventSeverity::Info,
            serde_json::json!({}),
        );
        if let Some(t) = tenant {
            e = e.with_tenant_id(t);
        }
        e
    };
    let mk_hook = |id: String, filter: HookEventFilter| HookConfig {
        id,
        name: "h".into(),
        preset: HookTargetPreset::Webhook,
        url: "https://hooks.example.com/cb".into(),
        secret_masked: None,
        enabled: true,
        dedup_window_secs: 0,
        filter,
    };

    let tenant_a_hook = mk_hook(
        hook_a_id.clone(),
        HookEventFilter {
            event_types: vec!["object.*".into()],
            min_severity: EventSeverity::Info,
            subjects: vec!["bucket-a/*".into()],
            tenant_scope: Some("tenant-a".into()),
        },
    );
    let evt_a = mk_evt("object.created", "bucket-a/file.txt", None);
    let evt_b = mk_evt("object.created", "bucket-b/secret.txt", None);
    let evt_a_wrong_tenant = mk_evt("object.created", "bucket-a/file.txt", Some("tenant-b"));
    let evt_a_same_tenant = mk_evt("object.created", "bucket-a/file.txt", Some("tenant-a"));
    let evt_empty_subject = mk_evt("object.created", "", Some("tenant-a"));

    assert!(HookEngine::matches_hook(&tenant_a_hook, &evt_a));
    assert!(HookEngine::matches_hook(&tenant_a_hook, &evt_a_same_tenant));
    assert!(!HookEngine::matches_hook(&tenant_a_hook, &evt_b));
    assert!(!HookEngine::matches_hook(
        &tenant_a_hook,
        &evt_a_wrong_tenant
    ));
    assert!(!HookEngine::matches_hook(
        &tenant_a_hook,
        &evt_empty_subject
    ));

    // Empty subjects MUST NEVER match all subjects for a user-scoped hook.
    let empty_subjects_filter = HookEventFilter {
        event_types: vec!["object.*".into()],
        min_severity: EventSeverity::Info,
        subjects: vec![],
        tenant_scope: Some("tenant-a".into()),
    };
    assert!(!HookEngine::matches_filter(&empty_subjects_filter, &evt_a));
    assert!(!HookEngine::matches_hook(
        &mk_hook(hook_a_id.clone(), empty_subjects_filter),
        &evt_a
    ));

    // Legacy/unscoped `u.*` hook without tenant_scope MUST fail closed.
    let unscoped_user_hook = mk_hook(
        hook_a_id,
        HookEventFilter {
            event_types: vec!["object.*".into()],
            min_severity: EventSeverity::Info,
            subjects: vec![],
            tenant_scope: None,
        },
    );
    assert!(!HookEngine::matches_hook(&unscoped_user_hook, &evt_a));

    // Misaligned hook ID vs tenant_scope MUST fail closed.
    let misaligned_hook = mk_hook(
        hook_b_id,
        HookEventFilter {
            event_types: vec!["object.*".into()],
            min_severity: EventSeverity::Info,
            subjects: vec!["bucket-a/*".into()],
            tenant_scope: Some("tenant-a".into()),
        },
    );
    assert!(!HookEngine::matches_hook(&misaligned_hook, &evt_a));

    // Admin hook (non-`u.*` ID, tenant_scope: None, empty subjects) behavior is unchanged.
    let admin_hook = mk_hook(
        "admin-ops".into(),
        HookEventFilter {
            event_types: vec!["object.*".into()],
            min_severity: EventSeverity::Info,
            subjects: vec![],
            tenant_scope: None,
        },
    );
    assert!(HookEngine::matches_hook(&admin_hook, &evt_a));
    assert!(HookEngine::matches_hook(&admin_hook, &evt_b));
}

#[tokio::test]
async fn blocked_fanout_bounds_live_tasks_and_reports_in_registry_order() {
    use super::{HookDispatcherConfig, HookEngine, HookUpsertRequest};
    use contracts::events::{CloudEvent, EventSeverity, HookEventFilter, HookTargetPreset};
    use std::{sync::Arc, time::Duration};
    use tokio::sync::{mpsc, oneshot};
    use transport::http_client::{HostResolver, ResolveFuture};

    struct BlockedResolver(mpsc::Sender<oneshot::Sender<()>>);

    impl HostResolver for BlockedResolver {
        fn resolve<'a>(&'a self, _: &'a str, _: u16, _: bool) -> ResolveFuture<'a> {
            Box::pin(async move {
                let (release, wait) = oneshot::channel();
                self.0.send(release).await.unwrap();
                // Dropping the sender releases the lookup with no addresses.
                let _ = wait.await;
                Ok(Vec::new())
            })
        }
    }

    let (started, mut sends) = mpsc::channel(16);
    let engine = HookEngine::with_host_resolver(
        HookDispatcherConfig {
            max_retries: 0,
            request_timeout: Duration::from_secs(30),
            ..Default::default()
        },
        Arc::new(BlockedResolver(started)),
    )
    .unwrap();
    let event = CloudEvent::new(
        "evt-1",
        "gamja/gw-s3",
        "object.created",
        1_700_000_000_000,
        "bucket/file",
        EventSeverity::Info,
        serde_json::json!({}),
    );
    let mut request = HookUpsertRequest {
        id: "disabled".into(),
        name: "fanout".into(),
        preset: HookTargetPreset::Webhook,
        url: "https://hooks.example.com/hook".into(),
        secret: None,
        enabled: false,
        dedup_window_secs: 0,
        filter: HookEventFilter::default(),
    };
    engine.upsert_hook(&request).unwrap();
    assert!(engine.dispatch_event(&event).await.unwrap().is_empty());

    request.enabled = true;
    for i in (0..33).rev() {
        request.id = format!("hook-{i:02}");
        engine.upsert_hook(&request).unwrap();
    }
    request.id = "miss".into();
    request.filter.event_types = vec!["other.*".into()];
    engine.upsert_hook(&request).unwrap();

    let baseline = Arc::strong_count(&engine.state);
    let block_sends = async {
        let mut held = Vec::new();
        for _ in 0..16 {
            held.push(sends.recv().await.unwrap());
        }
        // Each spawned delivery owns one engine clone, including any permit waiters.
        assert_eq!(Arc::strong_count(&engine.state) - baseline, 16);
        // Fail one lookup at a time. Replacements must start while 15 remain blocked.
        held.pop();
        for _ in 16..33 {
            let release = sends.recv().await.unwrap();
            assert_eq!(Arc::strong_count(&engine.state) - baseline, 16);
            drop(release);
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(engine.dispatch_event(&event), block_sends)
    })
    .await
    .expect("fanout stalled");
    let reports = result.unwrap();
    assert_eq!(reports.len(), 34);
    for (i, report) in reports[..33].iter().enumerate() {
        assert_eq!(report.hook_id, format!("hook-{i:02}"));
        assert!(report.dlq_entry.is_some());
    }
    assert_eq!(reports[33].hook_id, "miss");
    assert!(reports[33].skipped_filter);
    assert_eq!(Arc::strong_count(&engine.state), baseline);
}
