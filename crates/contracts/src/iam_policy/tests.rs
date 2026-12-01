use super::{matcher::find_literal, *};

fn reference_glob(pattern: &str, text: &str) -> bool {
    let (mut p, mut t, mut star, mut checkpoint) = (0, 0, None, 0);
    while t < text.len() {
        let pc = pattern[p..].chars().next();
        let tc = text[t..].chars().next().unwrap();
        if pc == Some('?') || pc == Some(tc) {
            p += pc.unwrap().len_utf8();
            t += tc.len_utf8();
        } else if pc == Some('*') {
            star = Some(p);
            p += 1;
            checkpoint = t;
        } else if let Some(position) = star {
            if checkpoint >= text.len() {
                return false;
            }
            checkpoint += text[checkpoint..].chars().next().unwrap().len_utf8();
            t = checkpoint;
            p = position + 1;
        } else {
            return false;
        }
    }
    while pattern[p..].starts_with('*') {
        p += 1;
    }
    p == pattern.len()
}

#[test]
fn compiled_matcher_matches_reference_glob_variants_mixed_case_and_unicode() {
    let patterns = [
        "",
        "*",
        "***",
        "?",
        "??",
        "*?",
        "?*",
        "*?*",
        "literal",
        "prefix*",
        "prefix***",
        "*suffix",
        "*contains*",
        "pre*suf",
        "ab*bc",
        "a*b*c",
        "*a*b*",
        "a/*/?.txt",
        "a/**/?.txt",
        "?a?b?",
        "*?a*b?*",
        "s3:getobject",
        "S3:GetObject",
        "S3:Get*Object",
        "S3:?et*Obj??t",
        "*GET*",
        "S3:???*",
        r"arn:aws:s3:::bucket/dir\file",
        r"arn:aws:s3:::bucket/\*\?",
        r"arn:aws:s3:::bucket/[a-z]+(1).{2}$^*",
        "arn:aws:s3:::Bucket/감*다/?/É",
        "arn:aws:s3:::bucket/*aa?b*",
    ];
    let texts = [
        "",
        "a",
        "ab",
        "abc",
        "abbc",
        "axxxb",
        "axbxc",
        "literal",
        "Literal",
        "prefix",
        "prefix123",
        "123suffix",
        "xxcontainsyy",
        "pre_mid_suf",
        "presuf",
        "a/long/path/감.txt",
        "a//감.txt",
        "a/감.txt",
        "감",
        "s3:GetObject",
        "S3:GETOBJECT",
        "s3:getobject",
        "s3:GetMultipartObject",
        "s3:PutObject",
        "s3:xet123objABt",
        r"arn:aws:s3:::bucket/dir\file",
        r"arn:aws:s3:::bucket/\*\?",
        r"arn:aws:s3:::bucket/[a-z]+(1).{2}$^tail",
        "arn:aws:s3:::bucket/감나다/힣/É",
        "arn:aws:s3:::Bucket/감나다/힣/É",
        "arn:aws:s3:::Bucket/감나다/힣/é",
        "arn:aws:s3:::bucket/zzaaaabzz",
    ];
    for pattern in patterns {
        let matcher = GlobMatcher::compile(pattern);
        let lower = pattern.to_ascii_lowercase();
        for text in texts {
            assert_eq!(
                matcher.matches::<false>(text),
                reference_glob(pattern, text)
            );
            assert_eq!(
                matcher.matches::<true>(text),
                reference_glob(&lower, &text.to_ascii_lowercase())
            );
        }
    }
    assert_eq!(
        (
            find_literal::<true>("abc", ""),
            find_literal::<false>("abc", "")
        ),
        (Some(0), Some(0))
    );
    assert!(!GlobMatcher::compile("É").matches::<true>("é"));
    assert!(GlobMatcher::compile("?").matches::<true>("감"));
    assert!(!GlobMatcher::compile("?").matches::<true>("ab"));
}

#[test]
fn scope_limits_and_s3_bucket_coverage_enforce_boundaries() {
    let ddb = r#"{"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":"dynamodb:*","Resource":"arn:aws:dynamodb:*:*:table/t*"},
        {"Effect":"Deny","Action":"dynamodb:DeleteItem","Resource":"arn:aws:dynamodb:*:*:table/t_priv*"}]}"#;
    assert!(CompiledIamPolicy::from_json(ddb, PolicyLimits::S3, PolicyScope::S3).is_err());
    let general =
        CompiledIamPolicy::from_json(ddb, PolicyLimits::GENERAL, PolicyScope::Any).unwrap();
    assert!(general.allows(
        "DynamoDB:PutItem",
        "arn:aws:dynamodb:us-east-1:0:table/t_pub"
    ));
    assert!(!general.allows(
        "DYNAMODB:DELETEITEM",
        "arn:aws:dynamodb:us-east-1:0:table/t_priv_1"
    ));

    let many = format!(
        r#"{{"Statement":[{}]}}"#,
        vec![r#"{"Effect":"Allow","Action":"*","Resource":"*"}"#; 65].join(",")
    );
    assert!(CompiledIamPolicy::from_json(&many, PolicyLimits::AUTH, PolicyScope::S3).is_err());
    assert!(CompiledIamPolicy::from_json(&many, PolicyLimits::S3, PolicyScope::S3).is_ok());

    let big = format!(
        r#"{{"Statement":[{{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::b/{}"}}]}}"#,
        "a".repeat(16 * 1024)
    );
    assert!(CompiledIamPolicy::from_json(&big, PolicyLimits::AUTH, PolicyScope::S3).is_err());

    for (action, res, bucket, covered) in [
        ("s3:*", "arn:aws:s3:::*", "shared", true),
        ("s3:GetObject", "arn:aws:s3:::shared/*", "shared", true),
        ("s3:GetObject", "arn:aws:s3:::shared/*", "other", false),
        ("s3:GetObject", "arn:aws:s3:::shared/?", "shared", false),
        ("s3:GetObject", "arn:aws:s3:::shared*", "shared", false),
    ] {
        let j = format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"{action}","Resource":"{res}"}}]}}"#
        );
        let p = CompiledIamPolicy::from_json(&j, PolicyLimits::AUTH, PolicyScope::S3).unwrap();
        assert_eq!(p.covers_s3_bucket_objects(bucket), covered);
    }
}

#[test]
fn multi_service_scope_and_session_limits_enforce_strict_boundaries() {
    let valid = r#"{"Version":"2012-10-17","Statement":[
        {"Effect":"Allow","Action":["S3:GetObject","DynamoDB:PutItem","GamjaVector:Query","STS:AssumeRole","sts:GetCallerIdentity"],
         "Resource":["arn:aws:s3:::data/*","arn:aws:dynamodb:*:*:table/orders*","arn:aws:gamjavector:*:*:index/docs","arn:aws:iam::123456789012:role/app-role"]},
        {"Effect":"Allow","Action":"*","Resource":"*"},
        {"Effect":"Deny","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::data/locked/*"}]}"#;
    let policy =
        CompiledIamPolicy::from_json(valid, PolicyLimits::SESSION, PolicyScope::MultiService)
            .unwrap();
    for (act, res, ok) in [
        ("s3:getobject", "arn:aws:s3:::data/a.txt", true),
        (
            "DYNAMODB:PUTITEM",
            "arn:aws:dynamodb:us-east-1:0:table/orders_1",
            true,
        ),
        (
            "gamjavector:query",
            "arn:aws:gamjavector:us-east-1:0:index/docs",
            true,
        ),
        (
            "sts:assumerole",
            "arn:aws:iam::123456789012:role/app-role",
            true,
        ),
        ("STS:GETCALLERIDENTITY", "*", true),
        ("S3:DeleteObject", "arn:aws:s3:::data/locked/x", false),
    ] {
        assert_eq!(policy.allows(act, res), ok);
    }

    for bad_act in [
        "ec2:*",
        "ec2:DescribeInstances",
        "iam:*",
        "iam:CreateUser",
        "sts:*",
        "sts:foo",
        "sts:AssumeRoleWithWebIdentity",
        "",
    ] {
        let j = format!(
            r#"{{"Statement":[{{"Effect":"Allow","Action":{bad_act:?},"Resource":"*"}}]}}"#
        );
        assert!(
            CompiledIamPolicy::from_json(&j, PolicyLimits::SESSION, PolicyScope::MultiService)
                .is_err()
        );
    }
    for bad_res in [
        "arn:aws:ec2:us-east-1:123:instance/i-1",
        "arn:aws:iam::123:user/x",
        "arn:aws:dynamodb:us-east-1:123:index/idx",
        "arn:aws:s3:us-east-1:123:accesspoint/ap",
        "bucket/key",
        "",
    ] {
        let j = format!(
            r#"{{"Statement":[{{"Effect":"Allow","Action":"s3:GetObject","Resource":{bad_res:?}}}]}}"#
        );
        assert!(
            CompiledIamPolicy::from_json(&j, PolicyLimits::SESSION, PolicyScope::MultiService)
                .is_err()
        );
    }

    let (prefix, suffix) = (
        r#"{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::b/"#,
        r#""}]}"#,
    );
    let fill = 2048 - prefix.len() - suffix.len();
    assert!(
        CompiledIamPolicy::from_json(
            &format!("{prefix}{}{suffix}", "a".repeat(fill)),
            PolicyLimits::SESSION,
            PolicyScope::MultiService
        )
        .is_ok()
    );
    assert!(
        CompiledIamPolicy::from_json(
            &format!("{prefix}{}{suffix}", "a".repeat(fill + 1)),
            PolicyLimits::SESSION,
            PolicyScope::MultiService
        )
        .is_err()
    );
}
