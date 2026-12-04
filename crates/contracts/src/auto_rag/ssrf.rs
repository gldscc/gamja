#![forbid(unsafe_code)]
//! Strict SSRF validation for Auto-RAG external embedding endpoints.

use model::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_unspecified()
        || octets[0] == 0
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        || (octets[0] == 198 && (octets[1] & 0b1111_1110) == 18)
        || octets[0] >= 240
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return v4.is_loopback() || is_forbidden_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
        || (seg0 & 0xffc0) == 0xfec0
        || (seg0 == 0x2001 && ip.segments()[1] == 0x0db8)
}

fn is_obfuscated_numeric_host(host: &str) -> bool {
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

fn validate_port_str(port_str: &str) -> Result<()> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid port in embed endpoint_url".into()))?;
    if port == 0 {
        return Err(Error::InvalidArgument(
            "embed endpoint_url port must be nonzero".into(),
        ));
    }
    Ok(())
}

fn parse_authority_host(authority: &str) -> Result<&str> {
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::InvalidArgument(
            "embed endpoint_url must not be empty or contain embedded credentials".into(),
        ));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(Error::InvalidArgument(
                "malformed IPv6 host in embed endpoint_url".into(),
            ));
        };
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(Error::InvalidArgument(
                    "invalid port separator in embed endpoint_url".into(),
                ));
            };
            validate_port_str(port_str)?;
        }
        return Ok(host);
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(Error::InvalidArgument(
                "unbracketed IPv6 host in embed endpoint_url".into(),
            ));
        }
        validate_port_str(port_str)?;
        Ok(host)
    } else {
        Ok(authority)
    }
}

/// Validate an embedding endpoint URL against SSRF vectors.
pub fn validate_embed_url(url: &str, allow_local_loopback: bool) -> Result<()> {
    if url.is_empty()
        || url.len() > 2048
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Error::InvalidArgument(
            "embed endpoint_url must be 1..=2048 non-whitespace bytes".into(),
        ));
    }
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(Error::InvalidArgument(
            "embed endpoint_url must use https:// or http:// scheme".into(),
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = parse_authority_host(&rest[..authority_end])?;
    if host.is_empty() {
        return Err(Error::InvalidArgument(
            "embed endpoint_url host must be non-empty".into(),
        ));
    }
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(Error::InvalidArgument(
            "embed endpoint_url host is invalid".into(),
        ));
    }

    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        let is_loopback = match ip {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => {
                v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
            }
        };
        if is_loopback {
            if !allow_local_loopback {
                return Err(Error::InvalidArgument(
                    "loopback embed endpoint requires allow_local_loopback=true".into(),
                ));
            }
            return Ok(());
        }
        let forbidden = match ip {
            IpAddr::V4(v4) => is_forbidden_ipv4(v4),
            IpAddr::V6(v6) => is_forbidden_ipv6(v6),
        };
        if forbidden {
            return Err(Error::InvalidArgument(
                "embed endpoint_url targets a forbidden private/link-local/unspecified IP".into(),
            ));
        }
        if !is_https {
            return Err(Error::InvalidArgument(
                "public embed endpoint_url requires https://".into(),
            ));
        }
        return Ok(());
    }

    if host_lower == "localhost" {
        if !allow_local_loopback {
            return Err(Error::InvalidArgument(
                "localhost embed endpoint requires allow_local_loopback=true".into(),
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
            "embed endpoint_url rejects internal, single-label, or obfuscated hosts".into(),
        ));
    }
    if !is_https {
        return Err(Error::InvalidArgument(
            "public embed endpoint_url requires https://".into(),
        ));
    }
    Ok(())
}
