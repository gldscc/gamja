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
