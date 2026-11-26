use super::{PeerPrincipal, PeerRole, SPIFFE_ROLE_PREFIX, validate_node_id};
use der::{Decode, Header, Reader, SliceReader, Tag, TagNumber, asn1::ObjectIdentifier};
use model::{Error, Result};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::net::IpAddr;

/// `id-ce-subjectAltName` (`2.5.29.17`).
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

// Canonical DER OID value bytes (without outer tag/length).
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG: &[u8] = &[0x55, 0x04, 0x0a];
pub(super) const OID_EXT_SKI: &[u8] = &[0x55, 0x1d, 0x0e];
pub(super) const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
pub(super) const OID_EXT_SAN: &[u8] = &[0x55, 0x1d, 0x11];
pub(super) const OID_EXT_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
pub(super) const OID_EXT_AKI: &[u8] = &[0x55, 0x1d, 0x23];
pub(super) const OID_EXT_EKU: &[u8] = &[0x55, 0x1d, 0x25];
pub(super) const OID_KP_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
pub(super) const OID_KP_CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];

/// Parse `spiffe://gamja.local/role/<role>/id/<node_id>` strictly.
pub fn parse_spiffe_uri(uri: &str) -> Result<(PeerRole, String)> {
    let rest = uri
        .strip_prefix(SPIFFE_ROLE_PREFIX)
        .ok_or(Error::Unauthorized)?;
    let (role_str, tail) = rest.split_once("/id/").ok_or(Error::Unauthorized)?;
    if tail.contains('/') || tail.contains('?') || tail.contains('#') {
        return Err(Error::Unauthorized);
    }
    let role = PeerRole::parse(role_str).ok_or(Error::Unauthorized)?;
    validate_node_id(tail).map_err(|_| Error::Unauthorized)?;
    Ok((role, tail.to_owned()))
}

/// Extract a required [`PeerPrincipal`] from a DER-encoded X.509v3 leaf certificate.
/// Fails closed with `Error::Unauthorized` if no valid Gamja SPIFFE URI SAN is present.
pub fn extract_peer_principal(cert_der: &[u8]) -> Result<PeerPrincipal> {
    let fingerprint = crate::tls::writer_id(cert_der);
    let (role, node_id) = parse_cert_spiffe_san(cert_der)?.ok_or(Error::Unauthorized)?;
    Ok(PeerPrincipal {
        fingerprint,
        role,
        node_id,
    })
}

/// Extract a required [`PeerPrincipal`] from a PEM-encoded X.509v3 leaf certificate.
pub fn extract_peer_principal_from_pem(cert_pem: &[u8]) -> Result<PeerPrincipal> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid peer certificate PEM"))?;
    extract_peer_principal(cert.as_ref())
}

/// Extract `notAfter` UNIX timestamp (in seconds) from a DER-encoded X.509 certificate.
pub fn cert_not_after_unix_secs(cert_der: &[u8]) -> Result<u64> {
    let mut tbs = tbs_reader(cert_der)?;
    skip_version_and_serial(&mut tbs)?;
    // signature, issuer
    skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    let validity_body = skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    let mut val = SliceReader::new(validity_body).map_err(|_| Error::Unauthorized)?;
    // skip notBefore
    skip_tlv(&mut val, None)?;
    // read notAfter
    let hdr = Header::decode(&mut val).map_err(|_| Error::Unauthorized)?;
    let raw = val
        .read_slice(hdr.length())
        .map_err(|_| Error::Unauthorized)?;
    parse_asn1_time(hdr.tag(), raw)
}

/// Extract `notAfter` UNIX timestamp (in seconds) from a PEM-encoded X.509 certificate.
pub fn cert_pem_not_after_unix_secs(cert_pem: &[u8]) -> Result<u64> {
    let cert = CertificateDer::from_pem_slice(cert_pem)
        .map_err(|_| Error::InvalidArgument("invalid certificate PEM"))?;
    cert_not_after_unix_secs(cert.as_ref())
}

pub(super) fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(1 + 5 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else if len <= 0xff_ffff {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

pub(super) fn der_seq(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_set(body: &[u8]) -> Vec<u8> {
    der_tlv(0x31, body)
}

pub(super) fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

pub(super) fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

pub(super) fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub(super) fn der_uint_u64(value: u64) -> Vec<u8> {
    let raw = value.to_be_bytes();
    let first_nonzero = raw.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = &raw[first_nonzero..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(slice);
    der_tlv(0x02, &body)
}

pub(super) fn encode_dn(org: &str, cn: &str) -> Vec<u8> {
    let mut org_atv = der_oid(OID_ORG);
    org_atv.extend_from_slice(&der_utf8_string(org));
    let org_rdn = der_set(&der_seq(&org_atv));

    let mut cn_atv = der_oid(OID_CN);
    cn_atv.extend_from_slice(&der_utf8_string(cn));
    let cn_rdn = der_set(&der_seq(&cn_atv));

    let mut dn = Vec::with_capacity(org_rdn.len() + cn_rdn.len());
    dn.extend_from_slice(&org_rdn);
    dn.extend_from_slice(&cn_rdn);
    der_seq(&dn)
}

pub(super) fn encode_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = der_oid(oid);
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xff]); // BOOLEAN TRUE
    }
    body.extend_from_slice(&der_octet_string(value_der));
    der_seq(&body)
}

pub(super) fn encode_san_extension(
    dns_names: &[String],
    ip_addrs: &[IpAddr],
    spiffe_uri: &str,
) -> Result<Vec<u8>> {
    let mut inner = Vec::new();
    let mut seen_dns = Vec::with_capacity(dns_names.len());
    for dns in dns_names {
        if dns.is_empty()
            || dns.len() > 253
            || !dns
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(Error::InvalidArgument("invalid DNS SAN entry"));
        }
        if !seen_dns.contains(dns) {
            // dNSName [2] IMPLICIT IA5String
            inner.extend_from_slice(&der_tlv(0x82, dns.as_bytes()));
            seen_dns.push(dns.clone());
        }
    }
    let mut seen_ips = Vec::with_capacity(ip_addrs.len());
    for &ip in ip_addrs {
        if !seen_ips.contains(&ip) {
            // iPAddress [7] IMPLICIT OCTET STRING
            match ip {
                IpAddr::V4(v4) => inner.extend_from_slice(&der_tlv(0x87, &v4.octets())),
                IpAddr::V6(v6) => inner.extend_from_slice(&der_tlv(0x87, &v6.octets())),
            }
            seen_ips.push(ip);
        }
    }
    // uniformResourceIdentifier [6] IMPLICIT IA5String
    inner.extend_from_slice(&der_tlv(0x86, spiffe_uri.as_bytes()));
    Ok(der_seq(&inner))
}

fn encode_spki_p256(pubkey_sec1: &[u8]) -> Vec<u8> {
    let mut alg = der_oid(OID_EC_PUBLIC_KEY);
    alg.extend_from_slice(&der_oid(OID_PRIME256V1));
    let mut body = der_seq(&alg);
    body.extend_from_slice(&der_bit_string(0, pubkey_sec1));
    der_seq(&body)
}

fn encode_ecdsa_sha256_alg_id() -> Vec<u8> {
    // RFC 5758 §3.2: parameters MUST be omitted for ecdsa-with-SHA256.
    der_seq(&der_oid(OID_ECDSA_SHA256))
}

pub(super) fn encode_tbs_certificate(
    serial: u64,
    issuer_dn_der: &[u8],
    not_before_unix: u64,
    not_after_unix: u64,
    subject_dn_der: &[u8],
    pubkey_sec1: &[u8],
    extensions: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let mut tbs = Vec::with_capacity(512);
    // version [0] EXPLICIT INTEGER v3(2)
    tbs.extend_from_slice(&der_tlv(0xa0, &der_uint_u64(2)));
    // serialNumber
    tbs.extend_from_slice(&der_uint_u64(serial));
    // signature AlgorithmIdentifier
    tbs.extend_from_slice(&encode_ecdsa_sha256_alg_id());
    // issuer Name
    tbs.extend_from_slice(issuer_dn_der);
    // validity SEQUENCE { notBefore, notAfter }
    let mut validity = encode_asn1_time(not_before_unix)?;
    validity.extend_from_slice(&encode_asn1_time(not_after_unix)?);
    tbs.extend_from_slice(&der_seq(&validity));
    // subject Name
    tbs.extend_from_slice(subject_dn_der);
    // subjectPublicKeyInfo
    tbs.extend_from_slice(&encode_spki_p256(pubkey_sec1));
    // extensions [3] EXPLICIT SEQUENCE OF Extension
    if !extensions.is_empty() {
        let mut exts_body = Vec::new();
        for ext in extensions {
            exts_body.extend_from_slice(ext);
        }
        tbs.extend_from_slice(&der_tlv(0xa3, &der_seq(&exts_body)));
    }
    Ok(der_seq(&tbs))
}

pub(super) fn encode_signed_certificate(tbs_der: &[u8], signature_der: &[u8]) -> Vec<u8> {
    let mut cert = Vec::with_capacity(tbs_der.len() + signature_der.len() + 32);
    cert.extend_from_slice(tbs_der);
    cert.extend_from_slice(&encode_ecdsa_sha256_alg_id());
    cert.extend_from_slice(&der_bit_string(0, signature_der));
    der_seq(&cert)
}

/// Convert UNIX seconds to UTC `(year, month, day, hour, minute, second)` (Howard Hinnant algorithm).
fn unix_secs_to_utc(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32, hour, minute, second)
}

/// Inverse of `unix_secs_to_utc`: UTC `(year, month, day, hour, minute, second)` -> UNIX seconds.
fn utc_to_unix_secs(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Result<u64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
        || year < 1970
    {
        return Err(Error::InvalidArgument("invalid ASN.1 UTC timestamp"));
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return Err(Error::InvalidArgument("timestamp precedes UNIX epoch"));
    }
    Ok((days as u64) * 86_400 + u64::from(hour) * 3600 + u64::from(min) * 60 + u64::from(sec))
}

fn encode_asn1_time(unix_secs: u64) -> Result<Vec<u8>> {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc(unix_secs);
    if (1950..=2049).contains(&year) {
        // RFC 5280 §4.1.2.5.1: UTCTime YYMMDDHHMMSSZ (tag 0x17)
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        Ok(der_tlv(0x17, s.as_bytes()))
    } else if (2050..=9999).contains(&year) {
        // RFC 5280 §4.1.2.5.2: GeneralizedTime YYYYMMDDHHMMSSZ (tag 0x18)
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x18, s.as_bytes()))
    } else {
        Err(Error::InvalidArgument(
            "certificate timestamp outside X.509 range",
        ))
    }
}

fn parse_asn1_time(tag: Tag, raw: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::Unauthorized)?;
    let parse_u32 = |s: &str| s.parse::<u32>().map_err(|_| Error::Unauthorized);
    if tag == Tag::UtcTime && text.len() == 13 && text.ends_with('Z') {
        let yy = i64::from(parse_u32(&text[0..2])?);
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let month = parse_u32(&text[2..4])?;
        let day = parse_u32(&text[4..6])?;
        let hour = parse_u32(&text[6..8])?;
        let min = parse_u32(&text[8..10])?;
        let sec = parse_u32(&text[10..12])?;
        utc_to_unix_secs(year, month, day, hour, min, sec)
    } else if tag == Tag::GeneralizedTime && text.len() == 15 && text.ends_with('Z') {
        let year = i64::from(parse_u32(&text[0..4])?);
        let month = parse_u32(&text[4..6])?;
        let day = parse_u32(&text[6..8])?;
        let hour = parse_u32(&text[8..10])?;
        let min = parse_u32(&text[10..12])?;
        let sec = parse_u32(&text[12..14])?;
        utc_to_unix_secs(year, month, day, hour, min, sec)
    } else {
        Err(Error::Unauthorized)
    }
}

fn tbs_reader(cert_der: &[u8]) -> Result<SliceReader<'_>> {
    let mut reader = SliceReader::new(cert_der).map_err(|_| Error::Unauthorized)?;
    let cert_header = Header::decode(&mut reader).map_err(|_| Error::Unauthorized)?;
    if cert_header.tag() != Tag::Sequence {
        return Err(Error::Unauthorized);
    }
    let cert_body = reader
        .read_slice(cert_header.length())
        .map_err(|_| Error::Unauthorized)?;
    if !reader.is_finished() {
        return Err(Error::Unauthorized);
    }
    let mut cert_reader = SliceReader::new(cert_body).map_err(|_| Error::Unauthorized)?;
    let tbs_header = Header::decode(&mut cert_reader).map_err(|_| Error::Unauthorized)?;
    if tbs_header.tag() != Tag::Sequence {
        return Err(Error::Unauthorized);
    }
    let tbs_body = cert_reader
        .read_slice(tbs_header.length())
        .map_err(|_| Error::Unauthorized)?;
    SliceReader::new(tbs_body).map_err(|_| Error::Unauthorized)
}

fn skip_version_and_serial(tbs: &mut SliceReader<'_>) -> Result<()> {
    let first = Header::decode(tbs).map_err(|_| Error::Unauthorized)?;
    if first.tag()
        == (Tag::ContextSpecific {
            constructed: true,
            number: TagNumber(0),
        })
    {
        tbs.read_slice(first.length())
            .map_err(|_| Error::Unauthorized)?;
        skip_tlv(tbs, Some(Tag::Integer))?;
    } else if first.tag() == Tag::Integer {
        tbs.read_slice(first.length())
            .map_err(|_| Error::Unauthorized)?;
    } else {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

pub(super) fn extract_subject_dn_der(cert_der: &[u8]) -> Result<Vec<u8>> {
    let mut tbs = tbs_reader(cert_der)?;
    skip_version_and_serial(&mut tbs)?;
    // signature, issuer, validity
    for _ in 0..3 {
        skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    }
    let subject_body = skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    Ok(der_seq(subject_body))
}

fn parse_cert_spiffe_san(cert_der: &[u8]) -> Result<Option<(PeerRole, String)>> {
    let mut tbs = tbs_reader(cert_der)?;
    skip_version_and_serial(&mut tbs)?;

    // signature (SEQUENCE), issuer (SEQUENCE), validity (SEQUENCE), subject (SEQUENCE),
    // subjectPublicKeyInfo (SEQUENCE)
    for _ in 0..5 {
        skip_tlv(&mut tbs, Some(Tag::Sequence))?;
    }

    let mut found: Option<(PeerRole, String)> = None;
    let mut saw_san_ext = false;
    while !tbs.is_finished() {
        let header = Header::decode(&mut tbs).map_err(|_| Error::Unauthorized)?;
        let body = tbs
            .read_slice(header.length())
            .map_err(|_| Error::Unauthorized)?;
        match header.tag() {
            Tag::ContextSpecific {
                constructed: false,
                number,
            } if number == TagNumber(1) || number == TagNumber(2) => {
                // issuerUniqueID [1] / subjectUniqueID [2]
            }
            Tag::ContextSpecific {
                constructed: true,
                number: TagNumber(3),
            } => {
                // [3] EXPLICIT Extensions (SEQUENCE OF Extension)
                let mut ext_wrap = SliceReader::new(body).map_err(|_| Error::Unauthorized)?;
                let seq_hdr = Header::decode(&mut ext_wrap).map_err(|_| Error::Unauthorized)?;
                if seq_hdr.tag() != Tag::Sequence {
                    return Err(Error::Unauthorized);
                }
                let exts_body = ext_wrap
                    .read_slice(seq_hdr.length())
                    .map_err(|_| Error::Unauthorized)?;
                if !ext_wrap.is_finished() {
                    return Err(Error::Unauthorized);
                }
                parse_extensions(exts_body, &mut found, &mut saw_san_ext)?;
            }
            _ => return Err(Error::Unauthorized),
        }
    }

    Ok(found)
}

fn skip_tlv<'a>(reader: &mut SliceReader<'a>, expected: Option<Tag>) -> Result<&'a [u8]> {
    let header = Header::decode(reader).map_err(|_| Error::Unauthorized)?;
    if let Some(tag) = expected
        && header.tag() != tag
    {
        return Err(Error::Unauthorized);
    }
    reader
        .read_slice(header.length())
        .map_err(|_| Error::Unauthorized)
}

fn parse_extensions(
    exts_body: &[u8],
    found: &mut Option<(PeerRole, String)>,
    saw_san_ext: &mut bool,
) -> Result<()> {
    let mut exts = SliceReader::new(exts_body).map_err(|_| Error::Unauthorized)?;
    while !exts.is_finished() {
        let ext_body = skip_tlv(&mut exts, Some(Tag::Sequence))?;
        let mut ext = SliceReader::new(ext_body).map_err(|_| Error::Unauthorized)?;
        let oid = ObjectIdentifier::decode(&mut ext).map_err(|_| Error::Unauthorized)?;

        // Optional critical BOOLEAN, followed by extnValue OCTET STRING.
        let mut next = Header::decode(&mut ext).map_err(|_| Error::Unauthorized)?;
        if next.tag() == Tag::Boolean {
            ext.read_slice(next.length())
                .map_err(|_| Error::Unauthorized)?;
            next = Header::decode(&mut ext).map_err(|_| Error::Unauthorized)?;
        }
        if next.tag() != Tag::OctetString {
            return Err(Error::Unauthorized);
        }
        let value = ext
            .read_slice(next.length())
            .map_err(|_| Error::Unauthorized)?;
        if !ext.is_finished() {
            return Err(Error::Unauthorized);
        }

        if oid == OID_SUBJECT_ALT_NAME {
            if *saw_san_ext {
                // RFC 5280 forbids duplicate SAN extensions; fail closed.
                return Err(Error::Unauthorized);
            }
            *saw_san_ext = true;
            parse_san_extension(value, found)?;
        }
    }
    Ok(())
}

fn parse_san_extension(san_der: &[u8], found: &mut Option<(PeerRole, String)>) -> Result<()> {
    let mut reader = SliceReader::new(san_der).map_err(|_| Error::Unauthorized)?;
    let seq_body = skip_tlv(&mut reader, Some(Tag::Sequence))?;
    if !reader.is_finished() {
        return Err(Error::Unauthorized);
    }
    let mut names = SliceReader::new(seq_body).map_err(|_| Error::Unauthorized)?;
    while !names.is_finished() {
        let header = Header::decode(&mut names).map_err(|_| Error::Unauthorized)?;
        let value = names
            .read_slice(header.length())
            .map_err(|_| Error::Unauthorized)?;
        // GeneralName::uniformResourceIdentifier is [6] IMPLICIT IA5String (primitive).
        if header.tag()
            == (Tag::ContextSpecific {
                constructed: false,
                number: TagNumber(6),
            })
        {
            let uri = std::str::from_utf8(value).map_err(|_| Error::Unauthorized)?;
            if uri.starts_with("spiffe://") {
                let parsed = parse_spiffe_uri(uri)?;
                if found.is_some() {
                    // Reject ambiguous multiple SPIFFE identities.
                    return Err(Error::Unauthorized);
                }
                *found = Some(parsed);
            }
        }
    }
    Ok(())
}
