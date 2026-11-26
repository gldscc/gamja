use super::*;
use serde_json::json;

fn identity() -> Identity {
    Identity {
        issuer: "https://idp.example".into(),
        subject: "alice".into(),
        groups: vec!["developers".into(), "role:root".into()],
        roles: vec![],
        claims: BTreeMap::from([("realm_access.roles".into(), vec!["storage-readers".into()])]),
        ..Default::default()
    }
}
fn policy(csv: &str) -> Arc<Policy> {
    Arc::new(
        Policy::new(Settings {
            scopes: vec!["groups".into(), "realm_access.roles".into()],
            default_role: None,
            policy_csv: csv.into(),
        })
        .unwrap(),
    )
}
#[test]
fn scoped_claims_inheritance_and_deny_override_do_not_trust_role_named_claims() {
    let p = policy(
        "g, realm_access.roles:storage-readers, role:viewer\ng, role:viewer, role:base\ng, role:base, role:viewer\np, role:base, objects, get, data/team/*, allow\np, role:viewer, objects, get, data/team/private/*, deny\np, role:root, *, *, *, allow",
    );
    let a = p.bind(&identity());
    assert!(a.allows("objects", "get", "data/team/file"));
    assert!(!a.allows("objects", "get", "data/team/private/file"));
    assert!(!a.allows("objects", "get", "data/other/file"));
    assert!(!a.allows("system", "restart", "owner"));
    assert_eq!(
        a.roles().collect::<Vec<_>>(),
        vec!["role:base", "role:viewer"]
    );
    assert!(
        !policy("")
            .bind(&identity())
            .allows("objects", "get", "data/team/file")
    );
}
#[test]
fn s3_bucket_listing_provisioning_and_subtree_coverage_enforce_denies() {
    let id = identity();
    let a = policy(
        "g, groups:developers, role:viewer\np, role:viewer, buckets, get, data, allow\np, role:viewer, objects, get, data/team/*, allow",
    )
    .bind(&id);
    assert!(a.s3("s3:ListBucket", "arn:aws:s3:::data", false));
    assert!(!a.s3("s3:ListBucket", "arn:aws:s3:::data", true));
    assert!(a.s3("s3:GetObject", "arn:aws:s3:::data/team/file", true));
    assert!(!a.s3("s3:DeleteObject", "arn:aws:s3:::data/team/file", true));
    let a = policy(
        "g, developers, role:all\np, role:all, buckets, get, *, allow\np, role:all, objects, get, data/*, allow",
    )
    .bind(&id);
    assert!(a.s3("s3:ListBucket", "arn:aws:s3:::data", true));
    assert!(a.s3("s3:ListAllMyBuckets", "*", true));
    let a = policy(
        "g, developers, role:all\np, role:all, buckets, get, data, allow\np, role:all, objects, get, data/*, allow\np, role:all, objects, get, other/private/*, deny",
    )
    .bind(&id);
    assert!(a.s3("s3:ListBucket", "arn:aws:s3:::data", true));

    let a = policy(
        "g, groups:developers, role:team\np, role:team, buckets, create, team-*, allow\np, role:team, buckets, create, team-private, deny\np, role:team, shares, create, team-*, allow",
    )
    .bind(&id);
    assert!(a.can_attempt("buckets", "create"));
    assert!(a.can_attempt("shares", "create"));
    assert!(!a.can_attempt("buckets", "delete"));
    assert!(a.s3("s3:CreateBucket", "arn:aws:s3:::team-data", true));
    assert!(!a.s3("s3:CreateBucket", "arn:aws:s3:::other-data", true));
    assert!(!a.s3("s3:CreateBucket", "arn:aws:s3:::team-private", true));

    assert!(covers_prefix("team-*/docs/*", "team-a/docs/"));
    assert!(covers_prefix("team-*/*", "team-a/docs/deep/"));
    assert!(!covers_prefix("team-*/docs/*.txt", "team-a/docs/"));
    assert!(!covers_prefix("team-a/docs/", "team-a/docs/"));
    let a = policy(
        "g, groups:developers, role:dav\np, role:dav, files, *, team-*/*, allow\np, role:dav, files, *, team-a/private/*, deny",
    )
    .bind(&id);
    assert!(a.subtree("files", "delete", "team-a/docs/"));
    assert!(!a.subtree("files", "delete", "team-a/"));
    assert!(!a.subtree("files", "delete", "other/"));
}

#[test]
fn claims_capture_glob_csv_and_policy_settings_validation() {
    let mut settings = Settings {
        scopes: vec!["groups".into()],
        default_role: Some("role:viewer".into()),
        policy_csv: "p, role:viewer, buckets, get, public, allow".into(),
    };
    assert!(
        Arc::new(Policy::new(settings.clone()).unwrap())
            .bind(&identity())
            .allows("buckets", "get", "public")
    );
    for bad_csv in [
        "p, role:viewer, objects, get, [anything], allow".into(),
        "g, developers, administrator".into(),
        "g, developers, role:viewer\n".repeat(513),
        "g, \"unclosed, role:viewer".into(),
        "g, \"group\"junk, role:viewer".into(),
        "g, group, role:viewer, extra".into(),
    ] {
        settings.policy_csv = bad_csv;
        assert!(Policy::new(settings.clone()).is_err());
    }

    let mut dn_id = identity();
    dn_id.groups = vec!["CN=Storage,OU=Engineering".into()];
    let p = policy(
        "g, \"groups:CN=Storage,OU=Engineering\", role:viewer\np, role:viewer, buckets, get, data, allow",
    );
    assert!(p.bind(&dn_id).allows("buckets", "get", "data"));

    let extra = BTreeMap::from([
        ("realm_access".into(), json!({"roles":["storage-readers"]})),
        ("https://claims.example/team".into(), json!("team-a")),
        ("email".into(), json!("alice@example.com")),
        ("email_verified".into(), json!(false)),
        ("ignored".into(), json!("secret")),
    ]);
    let scopes = vec![
        "realm_access.roles".into(),
        "https://claims.example/team".into(),
        "email".into(),
    ];
    let captured = claims::capture(&scopes, &extra).unwrap();
    assert_eq!(captured["realm_access.roles"], vec!["storage-readers"]);
    assert_eq!(captured["https://claims.example/team"], vec!["team-a"]);
    assert!(!captured.contains_key("email"));
    assert!(!captured.contains_key("ignored"));
    let mut verified = extra;
    verified.insert("email_verified".into(), json!(true));
    assert_eq!(
        claims::capture(&scopes, &verified).unwrap()["email"],
        vec!["alice@example.com"]
    );

    for (p, t, expected) in [
        ("a*b*c", "abc", true),
        ("a*b*c", "axbyc", true),
        ("a*b*c", "acb", false),
        ("*aa*aa", "aaaa", true),
        ("a*a", "a", false),
        ("**", "anything", true),
        ("a.b", "aXb", false),
        ("*한*글", "한글", true),
    ] {
        assert_eq!(glob(p, t), expected, "{p} {t}");
    }
    assert_eq!(
        operation("replace", "group", Some(2)),
        Some(("devices", "replace", "group/2".into()))
    );
    assert!(operation("replace", "group", Some(u64::MAX)).is_none());

    for (name, target, expected) in [
        (
            "join_token_issue",
            "*",
            ("cluster", "create", "join_tokens"),
        ),
        (
            "join_token_revoke",
            "*",
            ("cluster", "delete", "join_tokens"),
        ),
        ("node_cordon", "agent-1", ("nodes", "cordon", "agent-1")),
        ("node_uncordon", "agent-1", ("nodes", "uncordon", "agent-1")),
        ("node_drain", "agent-1", ("nodes", "drain", "agent-1")),
        (
            "node_maintenance",
            "agent-1",
            ("nodes", "maintenance", "agent-1"),
        ),
        (
            "repl_step_down",
            "agent-1",
            ("replication", "step_down", "agent-1"),
        ),
        (
            "repl_promote",
            "agent-1",
            ("replication", "promote", "agent-1"),
        ),
        (
            "repl_reconcile",
            "agent-1",
            ("replication", "reconcile", "agent-1"),
        ),
        ("gc_trigger", "agent-1", ("storage", "gc", "agent-1")),
        ("audit_list", "*", ("audit", "get", "log")),
    ] {
        assert_eq!(
            operation(name, target, None),
            Some((expected.0, expected.1, expected.2.into())),
            "unexpected RBAC mapping for {name}"
        );
    }

    let ops_policy = policy(
        "g, groups:developers, role:ops\n\
         p, role:ops, storage, gc, agent-*, allow\n\
         p, role:ops, storage, gc, agent-prod, deny\n\
         p, role:ops, audit, get, log, allow",
    );
    let ops_access = ops_policy.bind(&identity());
    let (r, a, o) = operation("gc_trigger", "agent-1", None).unwrap();
    assert!(ops_access.allows(r, a, &o));
    let (r, a, o) = operation("gc_trigger", "agent-prod", None).unwrap();
    assert!(!ops_access.allows(r, a, &o));
    let (r, a, o) = operation("audit_list", "*", None).unwrap();
    assert!(ops_access.allows(r, a, &o));
    let (r, a, o) = operation("join_token_issue", "*", None).unwrap();
    assert!(!ops_access.allows(r, a, &o));
}
