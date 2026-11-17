use crate::Config;
#[test]
fn proxy_networks_are_explicit_and_still_require_forwarded_https() {
    let mut config = Config::new("https://storage.example.com").unwrap();
    let ingress = "10.244.4.19".parse().unwrap();
    assert!(!config.accepts_transport(ingress, Some("https")));
    config.trusted_proxy_cidrs = vec![
        "10.244.4.0/24".parse().unwrap(),
        "fd00:42::/64".parse().unwrap(),
    ];
    config.validate().unwrap();
    assert!(config.accepts_transport(ingress, Some("https")));
    assert!(!config.accepts_transport(ingress, None));
    assert!(!config.accepts_transport(ingress, Some("http")));
    assert!(!config.accepts_transport("10.244.5.19".parse().unwrap(), Some("https")));
    assert!(config.accepts_transport("fd00:42::3".parse().unwrap(), Some("https")));
    assert!(!config.accepts_transport("fd00:43::3".parse().unwrap(), Some("https")));
    let local = "127.0.0.1".parse().unwrap();
    assert!(config.accepts_transport(local, None));
    config.trusted_proxy_ips.push(local);
    assert!(!config.accepts_transport(local, None));
    assert!(config.accepts_transport(local, Some("https")));
    config.trusted_proxy_cidrs = vec!["10.244.4.0/24".parse().unwrap(); 17];
    assert!(config.validate().is_err());
}
