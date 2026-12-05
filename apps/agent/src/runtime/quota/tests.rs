use super::*;
use pool::QuotaScope;

#[test]
fn parse_quota_scope_maps_prefixed_and_plain_identifiers() {
    assert_eq!(
        parse_quota_scope("bucket:analytics"),
        QuotaScope::Bucket("analytics".into())
    );
    assert_eq!(
        parse_quota_scope("volume:docs"),
        QuotaScope::Volume("docs".into())
    );
    assert_eq!(
        parse_quota_scope("share:team"),
        QuotaScope::Volume("team".into())
    );
    assert_eq!(
        parse_quota_scope("tenant:acme"),
        QuotaScope::Tenant("acme".into())
    );
    assert_eq!(
        parse_quota_scope("analytics"),
        QuotaScope::Tenant("analytics".into())
    );
    assert_eq!(parse_quota_scope("*"), QuotaScope::Tenant("*".into()));
}

#[test]
fn signed_delta_handles_growth_shrink_and_equality() {
    assert_eq!(signed_delta(500, 200), 300);
    assert_eq!(signed_delta(200, 500), -300);
    assert_eq!(signed_delta(200, 200), 0);
}
