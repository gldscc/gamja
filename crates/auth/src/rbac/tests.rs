use super::*;
use serde_json::json;

fn id() -> Identity {
    Identity {
        issuer: "https://idp.example".into(),
        subject: "alice".into(),
        groups: vec!["developers".into(), "role:root".into()],
        roles: vec![],
        claims: BTreeMap::from([("realm_access.roles".into(), vec!["storage-readers".into()])]),
        ..Default::default()
    }
}
fn pol(csv: &str) -> Arc<Policy> {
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
fn rbac_inheritance_s3_provisioning_subtree_claims_glob_and_ops() {
    // Scoped claims, cyclic inheritance, deny override, never trusting role-named groups.
    let a = pol("g, realm_access.roles:storage-readers, role:viewer\ng, role:viewer, role:base\ng, role:base, role:viewer\np, role:base, objects, get, data/team/*, allow\np, role:viewer, objects, get, data/team/private/*, deny\np, role:root, *, *, *, allow").bind(&id());
    assert!(
        a.allows("objects", "get", "data/team/file")
            && !a.allows("objects", "get", "data/team/private/file")
            && !a.allows("objects", "get", "data/other/file")
            && !a.allows("system", "restart", "owner")
    );
    assert_eq!(
        a.roles().collect::<Vec<_>>(),
        vec!["role:base", "role:viewer"]
    );
    assert!(
        !pol("")
            .bind(&id())
            .allows("objects", "get", "data/team/file")
    );

    // S3 bucket listing, provisioning & subtree coverage.
    use contracts::iam_actions::s3 as s3_actions;
    let a = pol("g, groups:developers, role:viewer\np, role:viewer, buckets, get, data, allow\np, role:viewer, objects, get, data/team/*, allow").bind(&id());
    assert!(
        a.s3(s3_actions::LIST_BUCKET, "arn:aws:s3:::data", false)
            && !a.s3(s3_actions::LIST_BUCKET, "arn:aws:s3:::data", true)
            && a.s3(s3_actions::GET_OBJECT, "arn:aws:s3:::data/team/file", true)
            && !a.s3(
                s3_actions::DELETE_OBJECT,
                "arn:aws:s3:::data/team/file",
                true
            )
    );
    let all = pol("g, developers, role:all\np, role:all, buckets, get, *, allow\np, role:all, objects, get, data/*, allow\np, role:all, objects, get, other/private/*, deny").bind(&id());
    assert!(
        all.s3(s3_actions::LIST_BUCKET, "arn:aws:s3:::data", true)
            && all.s3(s3_actions::LIST_ALL_MY_BUCKETS, "*", true)
    );
    let team = pol("g, groups:developers, role:team\np, role:team, buckets, create, team-*, allow\np, role:team, buckets, create, team-private, deny\np, role:team, shares, create, team-*, allow").bind(&id());
    assert!(
        team.can_attempt("buckets", "create")
            && team.can_attempt("shares", "create")
            && !team.can_attempt("buckets", "delete")
    );
    assert!(
        team.s3(s3_actions::CREATE_BUCKET, "arn:aws:s3:::team-data", true)
            && !team.s3(s3_actions::CREATE_BUCKET, "arn:aws:s3:::other-data", true)
            && !team.s3(s3_actions::CREATE_BUCKET, "arn:aws:s3:::team-private", true)
    );

    for (pat, pfx, ok) in [
        ("team-*/docs/*", "team-a/docs/", true),
        ("team-*/*", "team-a/docs/deep/", true),
        ("team-*/docs/*.txt", "team-a/docs/", false),
        ("team-a/docs/", "team-a/docs/", false),
    ] {
        assert_eq!(covers_prefix(pat, pfx), ok);
    }
    let dav = pol("g, groups:developers, role:dav\np, role:dav, files, *, team-*/*, allow\np, role:dav, files, *, team-a/private/*, deny").bind(&id());
    assert!(
        dav.subtree("files", "delete", "team-a/docs/")
            && !dav.subtree("files", "delete", "team-a/")
            && !dav.subtree("files", "delete", "other/")
    );

    // CSV/Settings validation, quoted DN, claims capture.
    let mut s = Settings {
        scopes: vec!["groups".into()],
        default_role: Some("role:viewer".into()),
        policy_csv: "p, role:viewer, buckets, get, public, allow".into(),
    };
    assert!(
        Arc::new(Policy::new(s.clone()).unwrap())
            .bind(&id())
            .allows("buckets", "get", "public")
    );
    for bad in [
        "p, role:viewer, objects, get, [anything], allow".into(),
        "g, developers, administrator".into(),
        "g, developers, role:viewer\n".repeat(513),
        "g, \"unclosed, role:viewer".into(),
        "g, \"group\"junk, role:viewer".into(),
        "g, group, role:viewer, extra".into(),
    ] {
        s.policy_csv = bad;
        assert!(Policy::new(s.clone()).is_err());
    }
    let mut dn = id();
    dn.groups = vec!["CN=Storage,OU=Engineering".into()];
    assert!(pol("g, \"groups:CN=Storage,OU=Engineering\", role:viewer\np, role:viewer, buckets, get, data, allow").bind(&dn).allows("buckets", "get", "data"));

    let mut extra = BTreeMap::from([
        ("realm_access".into(), json!({"roles":["storage-readers"]})),
        ("https://claims.example/team".into(), json!("team-a")),
        ("email".into(), json!("alice@example.com")),
        ("email_verified".into(), json!(false)),
        ("ignored".into(), json!("secret")),
    ]);
    let scopes: Vec<String> = ["realm_access.roles", "https://claims.example/team", "email"]
        .into_iter()
        .map(Into::into)
        .collect();
    let cap = claims::capture(&scopes, &extra).unwrap();
    assert!(
        cap["realm_access.roles"] == ["storage-readers"]
            && cap["https://claims.example/team"] == ["team-a"]
            && !cap.contains_key("email")
            && !cap.contains_key("ignored")
    );
    extra.insert("email_verified".into(), json!(true));
    assert_eq!(
        claims::capture(&scopes, &extra).unwrap()["email"],
        vec!["alice@example.com"]
    );

    for (p, t, ok) in [
        ("a*b*c", "abc", true),
        ("a*b*c", "axbyc", true),
        ("a*b*c", "acb", false),
        ("*aa*aa", "aaaa", true),
        ("a*a", "a", false),
        ("**", "anything", true),
        ("a.b", "aXb", false),
        ("*한*글", "한글", true),
    ] {
        assert_eq!(glob(p, t), ok);
    }
    assert_eq!(
        operation("replace", "group", Some(2)),
        Some(("devices", "replace", "group/2".into()))
    );
    assert!(operation("replace", "group", Some(u64::MAX)).is_none());
    for (op, tgt, (r, act, obj)) in [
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
        ("node_cordon", "a1", ("nodes", "cordon", "a1")),
        ("node_uncordon", "a1", ("nodes", "uncordon", "a1")),
        ("node_drain", "a1", ("nodes", "drain", "a1")),
        ("node_maintenance", "a1", ("nodes", "maintenance", "a1")),
        ("repl_step_down", "a1", ("replication", "step_down", "a1")),
        ("repl_promote", "a1", ("replication", "promote", "a1")),
        ("repl_reconcile", "a1", ("replication", "reconcile", "a1")),
        ("gc_trigger", "a1", ("storage", "gc", "a1")),
        ("audit_list", "*", ("audit", "get", "log")),
    ] {
        assert_eq!(operation(op, tgt, None), Some((r, act, obj.into())));
    }
    let ops = pol("g, groups:developers, role:ops\np, role:ops, storage, gc, agent-*, allow\np, role:ops, storage, gc, agent-prod, deny\np, role:ops, audit, get, log, allow").bind(&id());
    for (op, tgt, ok) in [
        ("gc_trigger", "agent-1", true),
        ("gc_trigger", "agent-prod", false),
        ("audit_list", "*", true),
        ("join_token_issue", "*", false),
    ] {
        let (r, act, o) = operation(op, tgt, None).unwrap();
        assert_eq!(ops.allows(r, act, &o), ok);
    }
}
