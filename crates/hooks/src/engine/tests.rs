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
