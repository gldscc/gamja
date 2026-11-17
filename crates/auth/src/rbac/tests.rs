use super::*;
use serde_json::json;

fn identity() -> Identity {
    Identity {
        issuer: "https://idp.example".into(),
        subject: "alice".into(),
        groups: vec!["developers".into(), "role:root".into()],
        roles: vec![],
        claims: BTreeMap::from([("realm_access.roles".into(), vec!["storage-readers".into()])]),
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
fn s3_requires_whole_bucket_list_permission_but_catalog_can_filter() {
    let a=policy("g, groups:developers, role:viewer\np, role:viewer, buckets, get, data, allow\np, role:viewer, objects, get, data/team/*, allow").bind(&identity());
    assert!(a.s3("s3:ListBucket", "arn:aws:s3:::data", false));
    assert!(!a.s3("s3:ListBucket", "arn:aws:s3:::data", true));
    assert!(a.s3("s3:GetObject", "arn:aws:s3:::data/team/file", true));
    assert!(!a.s3("s3:DeleteObject", "arn:aws:s3:::data/team/file", true));
    let a=policy("g, developers, role:all\np, role:all, buckets, get, *, allow\np, role:all, objects, get, data/*, allow").bind(&identity());
    assert!(a.s3("s3:ListBucket", "arn:aws:s3:::data", true));
    assert!(a.s3("s3:ListAllMyBuckets", "*", true));
    let a = policy("g, developers, role:all\np, role:all, buckets, get, data, allow\np, role:all, objects, get, data/*, allow\np, role:all, objects, get, other/private/*, deny").bind(&identity());
    assert!(a.s3("s3:ListBucket", "arn:aws:s3:::data", true));
}
#[test]
fn default_role_is_explicit_and_settings_are_bounded() {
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
    settings.policy_csv = "p, role:viewer, objects, get, [anything], allow".into();
    assert!(Policy::new(settings.clone()).is_err());
    settings.policy_csv = "g, developers, administrator".into();
    assert!(Policy::new(settings.clone()).is_err());
    settings.policy_csv = "g, developers, role:viewer\n".repeat(513);
    assert!(Policy::new(settings).is_err());
}
#[test]
fn captures_only_selected_signed_claims_and_verified_email() {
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
}
#[test]
fn glob_is_literal_except_for_star_and_handles_repeated_segments() {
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
}

#[test]
fn csv_accepts_quoted_group_dns_and_rejects_malformed_columns() {
    let mut id = identity();
    id.groups = vec!["CN=Storage,OU=Engineering".into()];
    let p = policy(
        "g, \"groups:CN=Storage,OU=Engineering\", role:viewer\np, role:viewer, buckets, get, data, allow",
    );
    assert!(p.bind(&id).allows("buckets", "get", "data"));
    for csv in [
        "g, \"unclosed, role:viewer",
        "g, \"group\"junk, role:viewer",
        "g, group, role:viewer, extra",
    ] {
        assert!(
            Policy::new(Settings {
                scopes: vec!["groups".into()],
                default_role: None,
                policy_csv: csv.into()
            })
            .is_err()
        );
    }
}

#[test]
fn scoped_provisioning_button_is_a_hint_and_actual_names_still_obey_denies() {
    let a=policy("g, groups:developers, role:team\np, role:team, buckets, create, team-*, allow\np, role:team, buckets, create, team-private, deny\np, role:team, shares, create, team-*, allow").bind(&identity());
    assert!(a.can_attempt("buckets", "create"));
    assert!(a.can_attempt("shares", "create"));
    assert!(!a.can_attempt("buckets", "delete"));
    assert!(a.s3("s3:CreateBucket", "arn:aws:s3:::team-data", true));
    assert!(!a.s3("s3:CreateBucket", "arn:aws:s3:::other-data", true));
    assert!(!a.s3("s3:CreateBucket", "arn:aws:s3:::team-private", true));
}

#[test]
fn subtree_authorization_proves_full_coverage_and_rejects_hidden_descendants() {
    assert!(covers_prefix("team-*/docs/*", "team-a/docs/"));
    assert!(covers_prefix("team-*/*", "team-a/docs/deep/"));
    assert!(!covers_prefix("team-*/docs/*.txt", "team-a/docs/"));
    assert!(!covers_prefix("team-a/docs/", "team-a/docs/"));
    let a=policy("g, groups:developers, role:dav\np, role:dav, files, *, team-*/*, allow\np, role:dav, files, *, team-a/private/*, deny").bind(&identity());
    assert!(a.subtree("files", "delete", "team-a/docs/"));
    assert!(!a.subtree("files", "delete", "team-a/"));
    assert!(!a.subtree("files", "delete", "other/"));
}
