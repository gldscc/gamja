use super::time::encode_asn1_time;
use model::{Error, Result};
use std::net::IpAddr;

const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_ORG: &[u8] = &[0x55, 0x04, 0x0a];

pub(in crate::pki) fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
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

pub(in crate::pki) fn der_seq(body: &[u8]) -> Vec<u8> {
    der_tlv(0x30, body)
}

fn der_set(body: &[u8]) -> Vec<u8> {
    der_tlv(0x31, body)
}

pub(in crate::pki) fn der_oid(oid_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, oid_bytes)
}

pub(in crate::pki) fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

pub(in crate::pki) fn der_bit_string(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

pub(in crate::pki) fn der_uint_u64(value: u64) -> Vec<u8> {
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

pub(in crate::pki) fn encode_dn(org: &str, cn: &str) -> Vec<u8> {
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

pub(in crate::pki) fn encode_extension(oid: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let mut body = der_oid(oid);
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xff]); // BOOLEAN TRUE
    }
    body.extend_from_slice(&der_octet_string(value_der));
    der_seq(&body)
}

pub(in crate::pki) fn encode_san_extension(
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

pub(in crate::pki) fn encode_tbs_certificate(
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

pub(in crate::pki) fn encode_signed_certificate(tbs_der: &[u8], signature_der: &[u8]) -> Vec<u8> {
    let mut cert = Vec::with_capacity(tbs_der.len() + signature_der.len() + 32);
    cert.extend_from_slice(tbs_der);
    cert.extend_from_slice(&encode_ecdsa_sha256_alg_id());
    cert.extend_from_slice(&der_bit_string(0, signature_der));
    der_seq(&cert)
}
