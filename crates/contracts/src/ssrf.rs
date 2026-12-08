#![forbid(unsafe_code)]
//! Shared SSRF validation SSOT for external HTTP/HTTPS URLs and resolved IP addresses.

use model::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `true` when `ip` is an IPv4 loopback, IPv6 loopback (`::1`), or
/// IPv4-mapped IPv6 loopback (`::ffff:127.0.0.0/104`).
pub fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Returns `true` when `ip` falls in any non-public IPv4 range (private RFC1918,
/// link-local / cloud IMDS `169.254.0.0/16`, CGNAT `100.64.0.0/10`, IETF protocol
/// assignments `192.0.0.0/24`, 6to4 relay anycast `192.88.99.0/24`, unspecified,
/// multicast, broadcast, documentation, benchmark, or reserved `240.0.0.0/4`).
pub fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_unspecified()
        || octets[0] == 0
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || (octets[0] == 198 && (octets[1] & 0b1111_1110) == 18)
        || octets[0] >= 240
}

#[inline]
const fn embedded_ipv4(segs: &[u16; 8], hi: usize, lo: usize) -> Ipv4Addr {
    Ipv4Addr::from_bits(((segs[hi] as u32) << 16) | (segs[lo] as u32))
}

/// Returns `true` when `ip` falls in any non-public IPv6 range (IPv4-mapped forbidden/loopback,
/// unspecified, multicast, ULA `fc00::/7`, link-local `fe80::/10`, site-local `fec0::/10`,
/// discard-only `100::/64`, Teredo `2001::/32`, benchmarking `2001:2::/48`,
/// documentation `2001:db8::/32`, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48` (`64:ff9b::/32`),
/// SIIT IPv4-translated `::ffff:0:0/96`, 6to4 `2002::/16` embedding non-public IPv4, or
/// deprecated IPv4-compatible `::/96`).
pub fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4.is_loopback() || is_forbidden_ipv4(v4);
    }
    let segs = ip.segments();
    let seg0 = segs[0];
    let is_discard_only = segs[..4] == [0x0100, 0, 0, 0];
    let is_teredo = seg0 == 0x2001 && segs[1] == 0;
    let is_benchmarking = seg0 == 0x2001 && segs[1] == 0x0002 && segs[2] == 0;
    let is_nat64_well_known = segs[..6] == [0x0064, 0xff9b, 0, 0, 0, 0];
    let is_nat64_local = seg0 == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    let is_nat64_prefix = seg0 == 0x0064 && segs[1] == 0xff9b;
    let is_ipv4_compat = segs[..6] == [0; 6] && !ip.is_loopback();
    let is_ipv4_translated = segs[..4] == [0; 4] && segs[4] == 0xffff && segs[5] == 0;
    let is_6to4_non_global = seg0 == 0x2002 && {
        let v4 = embedded_ipv4(&segs, 1, 2);
        v4.is_loopback() || is_forbidden_ipv4(v4)
    };
    ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || (seg0 & 0xffc0) == 0xfec0
        || is_discard_only
        || is_teredo
        || is_benchmarking
        || (seg0 == 0x2001 && segs[1] == 0x0db8)
        || is_nat64_well_known
        || is_nat64_local
        || is_nat64_prefix
        || is_ipv4_compat
        || is_ipv4_translated
        || is_6to4_non_global
}

/// Returns `true` when `host` is an obfuscated integer, hex, octal, or shorthand
/// dotted-numeric IPv4 literal (e.g. `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`).
pub fn is_obfuscated_numeric_host(host: &str) -> bool {
    if host.parse::<u128>().is_ok() {
        return true;
    }
    if let Some(hex) = host.strip_prefix("0x").or_else(|| host.strip_prefix("0X"))
        && !hex.is_empty()
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2
        && parts.len() <= 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && (p.bytes().all(|b| b.is_ascii_digit())
                    || p.starts_with("0x")
                    || p.starts_with("0X"))
        })
    {
        return host.parse::<Ipv4Addr>().is_err();
    }
    false
}

/// Verify a resolved destination IP address against SSRF ranges and TLS requirements.
pub fn verify_resolved_ip(ip: IpAddr, is_https: bool, allow_loopback: bool) -> Result<()> {
    if is_loopback_ip(ip) {
        if !allow_loopback {
            return Err(Error::InvalidArgument(
                "resolved loopback address requires explicit loopback opt-in".into(),
            ));
        }
        return Ok(());
    }
    if !is_https {
        return Err(Error::InvalidArgument(
            "non-loopback external endpoint requires https://".into(),
        ));
    }
    let forbidden = match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    };
    if forbidden {
        return Err(Error::InvalidArgument(
            "resolved IP targets a forbidden private/link-local/unspecified range".into(),
        ));
    }
    Ok(())
}

fn validate_port_str(port_str: &str) -> Result<()> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid port in external URL".into()))?;
    if port == 0 {
        return Err(Error::InvalidArgument(
            "external URL port must be nonzero".into(),
        ));
    }
    Ok(())
}

fn parse_authority_host(authority: &str) -> Result<&str> {
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err(Error::InvalidArgument(
            "external URL must not be empty, contain backslashes, or embed credentials".into(),
        ));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(Error::InvalidArgument(
                "malformed IPv6 host in external URL".into(),
            ));
        };
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(Error::InvalidArgument(
                    "invalid port separator in external URL".into(),
                ));
            };
            validate_port_str(port_str)?;
        }
        return Ok(host);
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(Error::InvalidArgument(
                "unbracketed IPv6 host in external URL".into(),
            ));
        }
        validate_port_str(port_str)?;
        Ok(host)
    } else {
        Ok(authority)
    }
}

/// Validate an external HTTP/HTTPS URL against SSRF vectors (private/loopback/link-local/IMDS
/// IPs, obfuscated numeric hosts, internal/single-label hostnames, embedded credentials, and
/// non-loopback plaintext HTTP).
pub fn validate_external_url(url: &str, allow_loopback: bool) -> Result<()> {
    if url.is_empty()
        || url.len() > 2048
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Error::InvalidArgument(
            "external URL must be 1..=2048 non-whitespace bytes".into(),
        ));
    }
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(Error::InvalidArgument(
            "external URL must use https:// or http:// scheme".into(),
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = parse_authority_host(&rest[..authority_end])?;
    if host.is_empty() {
        return Err(Error::InvalidArgument(
            "external URL host must be non-empty".into(),
        ));
    }
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(Error::InvalidArgument(
            "external URL host is invalid".into(),
        ));
    }

    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        return verify_resolved_ip(ip, is_https, allow_loopback);
    }

    if host_lower == "localhost" {
        if !allow_loopback {
            return Err(Error::InvalidArgument(
                "localhost endpoint requires explicit loopback opt-in".into(),
            ));
        }
        return Ok(());
    }
    if host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || !host_lower.contains('.')
        || is_obfuscated_numeric_host(&host_lower)
    {
        return Err(Error::InvalidArgument(
            "external URL rejects internal, single-label, or obfuscated hosts".into(),
        ));
    }
    if !is_https {
        return Err(Error::InvalidArgument(
            "public external URL requires https://".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_url_rejects_ssrf_vectors_and_credentials() {
        for bad in [
            "",
            "ftp://example.com/hook",
            "http://example.com/hook",
            "https://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/hook",
            "http://127.0.0.1:8080/hook",
            "https://[::1]/hook",
            "https://[::ffff:127.0.0.1]/hook",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://172.16.0.5/internal",
            "https://192.168.1.1/internal",
            "https://100.64.0.1/internal",
            "https://192.0.0.1/internal",
            "https://192.88.99.1/internal",
            "https://0.0.0.0/internal",
            "https://[fe80::1]/internal",
            "https://[fd00::1]/internal",
            "https://[100::1]/internal",
            "https://[2001::1]/internal",
            "https://[2001:2::1]/internal",
            "https://[64:ff9b::169.254.169.254]/meta",
            "https://[64:ff9b::127.0.0.1]/hook",
            "https://[64:ff9b:1::10.0.0.1]/hook",
            "https://[::127.0.0.1]/hook",
            "https://[::169.254.169.254]/latest/meta-data/",
            "https://[::ffff:0:169.254.169.254]/latest/meta-data/",
            "https://[2002:7f00:0001::1]/hook",
            "https://0x7f000001/hook",
            "https://2130706433/hook",
            "https://0177.0.0.1/hook",
            "https://127.1/hook",
            "https://localhost/hook",
            "https://sub.localhost/hook",
            "https://svc.cluster.local/hook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://singlelabel/hook",
            "https://user:pass@example.com/hook",
            "https://user@example.com/hook",
            "https://169.254.169.254\\@example.com/hook",
            "https://example.com:0/hook",
        ] {
            assert!(
                validate_external_url(bad, false).is_err(),
                "expected rejection for {bad}"
            );
        }

        // Loopback opt-in permits localhost/127.0.0.1/[::1] but NEVER private/IMDS/obfuscated/creds.
        for allowed in [
            "http://127.0.0.1:8080/hook",
            "https://127.0.0.1:8443/hook",
            "http://[::1]:8080/hook",
            "http://localhost:8080/hook",
            "https://hooks.slack.com/services/T00/B00/XXX",
            "https://93.184.216.34/webhook",
        ] {
            assert!(
                validate_external_url(allowed, true).is_ok(),
                "expected loopback-enabled acceptance for {allowed}"
            );
        }
        for still_blocked in [
            "https://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://0x7f000001/hook",
            "https://user:pass@127.0.0.1/hook",
            "http://93.184.216.34/webhook",
            "http://example.com/webhook",
        ] {
            assert!(
                validate_external_url(still_blocked, true).is_err(),
                "expected rejection even with allow_loopback=true for {still_blocked}"
            );
        }
        assert!(
            validate_external_url("https://hooks.slack.com/services/T00/B00/XXX", false).is_ok()
        );
    }

    #[test]
    fn verify_resolved_ip_blocks_private_imds_and_loopback_unless_opted_in() {
        for blocked in [
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "192.0.0.1",
            "192.0.0.255",
            "192.88.99.1",
            "192.88.99.255",
            "0.0.0.0",
            "fe80::1",
            "fd00::1",
            "100::",
            "100::1",
            "2001::",
            "2001::dead:beef",
            "2001:2::",
            "2001:2::1",
            "::ffff:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::10.0.0.1",
            "64:ff9b::8.8.8.8",
            "::127.0.0.1",
            "::169.254.169.254",
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "2002:a9fe:a9fe::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(verify_resolved_ip(ip, true, false).is_err(), "{blocked}");
            assert!(verify_resolved_ip(ip, true, true).is_err(), "{blocked}");
        }
        for lp in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = lp.parse().unwrap();
            assert!(verify_resolved_ip(ip, true, false).is_err(), "{lp}");
            assert!(verify_resolved_ip(ip, false, false).is_err(), "{lp}");
            assert!(verify_resolved_ip(ip, false, true).is_ok(), "{lp}");
            assert!(verify_resolved_ip(ip, true, true).is_ok(), "{lp}");
        }
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        assert!(verify_resolved_ip(public, true, false).is_ok());
        assert!(verify_resolved_ip(public, false, true).is_err());
    }
}
