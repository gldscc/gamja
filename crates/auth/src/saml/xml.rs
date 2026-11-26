//! Bounded, XXE-proof XML parser, Exclusive C14N canonicalizer, and X.509 XMLDSig verifier.
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{Error, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_XML_BYTES: usize = 64 * 1024;
const MAX_XML_DEPTH: usize = 32;
const MAX_XML_NODES: usize = 2048;

#[derive(Clone, Debug)]
pub(crate) struct Element {
    pub raw_name: String,
    pub local: String,
    pub prefix: String,
    pub ns: String,
    pub attrs: Vec<Attr>,
    pub children: Vec<Node>,
    pub namespaces: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub(crate) struct Attr {
    pub raw_name: String,
    pub local: String,
    pub prefix: String,
    pub value: String,
}

#[derive(Clone, Debug)]
pub(crate) enum Node {
    Element(Element),
    Text(String),
}

impl Element {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.raw_name == name || a.local == name)
            .map(|a| a.value.as_str())
    }

    pub fn children_elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|node| match node {
            Node::Element(el) => Some(el),
            Node::Text(_) => None,
        })
    }

    pub fn find_local(&self, local: &str) -> Option<&Element> {
        self.children_elements().find(|el| el.local == local)
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        for node in &self.children {
            match node {
                Node::Text(t) => out.push_str(t),
                Node::Element(el) => out.push_str(&el.text()),
            }
        }
        out
    }
}

pub(crate) fn parse_xml(input: &str) -> Result<Element> {
    if input.len() > MAX_XML_BYTES {
        return Err(Error::InvalidArgument("XML document exceeds 64 KiB"));
    }
    let trimmed = input.trim_start_matches('\u{feff}');
    if trimmed.contains("<!DOCTYPE")
        || trimmed.contains("<!doctype")
        || trimmed.contains("<!ENTITY")
        || trimmed.contains("<!entity")
    {
        return Err(Error::Unauthorized);
    }
    let mut parser = Parser {
        src: trimmed,
        pos: 0,
        nodes: 0,
    };
    parser.skip_prolog()?;
    let root = parser.parse_element(0, &BTreeMap::new())?;
    parser.skip_ws();
    if parser.pos != parser.src.len() {
        return Err(Error::Unauthorized);
    }
    Ok(root)
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.src.as_bytes().get(self.pos) {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_prolog(&mut self) -> Result<()> {
        loop {
            self.skip_ws();
            if self.rest().starts_with("<?xml") {
                let end = self.rest().find("?>").ok_or(Error::Unauthorized)?;
                self.pos += end + 2;
            } else if self.rest().starts_with("<!--") {
                let end = self.rest().find("-->").ok_or(Error::Unauthorized)?;
                self.pos += end + 3;
            } else if self.rest().starts_with("<?") || self.rest().starts_with("<!") {
                return Err(Error::Unauthorized);
            } else {
                return Ok(());
            }
        }
    }

    fn parse_element(
        &mut self,
        depth: usize,
        parent_ns: &BTreeMap<String, String>,
    ) -> Result<Element> {
        if depth > MAX_XML_DEPTH {
            return Err(Error::Unauthorized);
        }
        self.nodes += 1;
        if self.nodes > MAX_XML_NODES {
            return Err(Error::Unauthorized);
        }
        if !self.rest().starts_with('<')
            || self.rest().starts_with("</")
            || self.rest().starts_with("<!")
            || self.rest().starts_with("<?")
        {
            return Err(Error::Unauthorized);
        }
        self.pos += 1;
        let raw_name = self.read_name()?;
        let mut attrs = Vec::new();
        let mut namespaces = parent_ns.clone();
        loop {
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.pos += 2;
                let (prefix, local) = {
                    let (p, l) = split_qname(&raw_name);
                    (p.to_owned(), l.to_owned())
                };
                let ns = namespaces.get(&prefix).cloned().unwrap_or_default();
                return Ok(Element {
                    raw_name,
                    local,
                    prefix,
                    ns,
                    attrs,
                    children: Vec::new(),
                    namespaces,
                });
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                break;
            }
            let attr_name = self.read_name()?;
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return Err(Error::Unauthorized);
            }
            self.pos += 1;
            self.skip_ws();
            let value = self.read_attr_value()?;
            if attr_name == "xmlns" {
                namespaces.insert(String::new(), value);
            } else if let Some(prefix) = attr_name.strip_prefix("xmlns:") {
                namespaces.insert(prefix.to_owned(), value);
            } else {
                let (prefix, local) = split_qname(&attr_name);
                attrs.push(Attr {
                    raw_name: attr_name.clone(),
                    local: local.into(),
                    prefix: prefix.into(),
                    value,
                });
            }
        }
        let (prefix, local) = {
            let (p, l) = split_qname(&raw_name);
            (p.to_owned(), l.to_owned())
        };
        let ns = namespaces.get(&prefix).cloned().unwrap_or_default();
        let mut children = Vec::new();
        loop {
            if self.rest().is_empty() {
                return Err(Error::Unauthorized);
            }
            if self.rest().starts_with("</") {
                self.pos += 2;
                let close_name = self.read_name()?;
                self.skip_ws();
                if close_name != raw_name || !self.rest().starts_with('>') {
                    return Err(Error::Unauthorized);
                }
                self.pos += 1;
                break;
            }
            if self.rest().starts_with("<!--") {
                let end = self.rest().find("-->").ok_or(Error::Unauthorized)?;
                self.pos += end + 3;
                continue;
            }
            if self.rest().starts_with("<![CDATA[") {
                let end = self.rest().find("]]>").ok_or(Error::Unauthorized)?;
                children.push(Node::Text(self.rest()[9..end].to_owned()));
                self.pos += end + 3;
                continue;
            }
            if self.rest().starts_with('<') {
                children.push(Node::Element(self.parse_element(depth + 1, &namespaces)?));
            } else {
                let end = self.rest().find('<').ok_or(Error::Unauthorized)?;
                let text = unescape_xml(&self.rest()[..end])?;
                self.pos += end;
                if !text.is_empty() {
                    children.push(Node::Text(text));
                }
            }
        }
        Ok(Element {
            raw_name,
            local,
            prefix,
            ns,
            attrs,
            children,
            namespaces,
        })
    }

    fn read_name(&mut self) -> Result<String> {
        let start = self.pos;
        while let Some(ch) = self.src[self.pos..].chars().next() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ':' | '.') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(Error::Unauthorized);
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn read_attr_value(&mut self) -> Result<String> {
        let quote = self.rest().chars().next().ok_or(Error::Unauthorized)?;
        if quote != '"' && quote != '\'' {
            return Err(Error::Unauthorized);
        }
        self.pos += 1;
        let end = self.rest().find(quote).ok_or(Error::Unauthorized)?;
        let raw = &self.rest()[..end];
        self.pos += end + 1;
        unescape_xml(raw)
    }
}

fn split_qname(raw: &str) -> (&str, &str) {
    match raw.split_once(':') {
        Some((p, l)) => (p, l),
        None => ("", raw),
    }
}

fn unescape_xml(raw: &str) -> Result<String> {
    if !raw.contains('&') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while let Some(amp) = raw[i..].find('&') {
        out.push_str(&raw[i..i + amp]);
        let after = &raw[i + amp + 1..];
        let semi = after.find(';').ok_or(Error::Unauthorized)?;
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                let code =
                    u32::from_str_radix(&entity[2..], 16).map_err(|_| Error::Unauthorized)?;
                out.push(char::from_u32(code).ok_or(Error::Unauthorized)?);
            }
            _ if entity.starts_with('#') => {
                let code = entity[1..]
                    .parse::<u32>()
                    .map_err(|_| Error::Unauthorized)?;
                out.push(char::from_u32(code).ok_or(Error::Unauthorized)?);
            }
            _ => return Err(Error::Unauthorized),
        }
        i += amp + 1 + semi + 1;
    }
    out.push_str(&raw[i..]);
    Ok(out)
}

/// Canonicalize an XML element with Exclusive C14N without comments.
pub(crate) fn canonicalize_exc_c14n(
    el: &Element,
    skip_signature_child: bool,
    inclusive_prefixes: &BTreeSet<String>,
) -> String {
    let mut out = String::new();
    let rendered_ns = BTreeMap::new();
    write_c14n(
        el,
        &rendered_ns,
        skip_signature_child,
        inclusive_prefixes,
        &mut out,
    );
    out
}

fn write_c14n(
    el: &Element,
    ancestor_ns: &BTreeMap<String, String>,
    skip_signature_child: bool,
    inclusive_prefixes: &BTreeSet<String>,
    out: &mut String,
) {
    out.push('<');
    out.push_str(&el.raw_name);

    let mut utilized_prefixes = BTreeSet::new();
    utilized_prefixes.insert(el.prefix.clone());
    for a in &el.attrs {
        if !a.prefix.is_empty() {
            utilized_prefixes.insert(a.prefix.clone());
        }
    }
    for p in inclusive_prefixes {
        if el.namespaces.contains_key(p) {
            utilized_prefixes.insert(p.clone());
        }
    }

    let mut next_ns = ancestor_ns.clone();
    let mut ns_decls = Vec::new();
    for p in utilized_prefixes {
        let uri = el.namespaces.get(&p).map(String::as_str).unwrap_or("");
        if ancestor_ns.get(&p).map(String::as_str) != Some(uri) && !(p.is_empty() && uri.is_empty())
        {
            ns_decls.push((p.clone(), uri.to_owned()));
            next_ns.insert(p, uri.to_owned());
        }
    }
    ns_decls.sort_by(|a, b| a.0.cmp(&b.0));
    for (p, uri) in ns_decls {
        if p.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(&p);
            out.push_str("=\"");
        }
        push_attr_escaped(&uri, out);
        out.push('"');
    }

    let mut attrs: Vec<_> = el.attrs.iter().collect();
    attrs.sort_by(|a, b| {
        let ns_a = if a.prefix.is_empty() {
            ""
        } else {
            el.namespaces
                .get(&a.prefix)
                .map(String::as_str)
                .unwrap_or("")
        };
        let ns_b = if b.prefix.is_empty() {
            ""
        } else {
            el.namespaces
                .get(&b.prefix)
                .map(String::as_str)
                .unwrap_or("")
        };
        ns_a.cmp(ns_b).then_with(|| a.local.cmp(&b.local))
    });
    for attr in attrs {
        out.push(' ');
        out.push_str(&attr.raw_name);
        out.push_str("=\"");
        push_attr_escaped(&attr.value, out);
        out.push('"');
    }
    out.push('>');

    for child in &el.children {
        match child {
            Node::Text(text) => push_text_escaped(text, out),
            Node::Element(child_el) => {
                if skip_signature_child
                    && child_el.local == "Signature"
                    && (child_el.ns.is_empty()
                        || child_el.ns == "http://www.w3.org/2000/09/xmldsig#")
                {
                    continue;
                }
                write_c14n(child_el, &next_ns, false, inclusive_prefixes, out);
            }
        }
    }

    out.push_str("</");
    out.push_str(&el.raw_name);
    out.push('>');
}

fn push_attr_escaped(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
}

fn push_text_escaped(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum PublicKeyAlgorithm {
    RsaSha256,
    EcdsaP256Sha256,
}

#[derive(Clone, Debug)]
pub(crate) struct CertPublicKey {
    pub alg: PublicKeyAlgorithm,
    pub key_bytes: Vec<u8>,
}

/// Extract public key bytes (`RSAPublicKey` DER or uncompressed P-256 point) from X.509 PEM cert.
pub(crate) fn parse_x509_pem(pem: &str) -> Result<CertPublicKey> {
    let start_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let start = pem
        .find(start_marker)
        .ok_or(Error::InvalidArgument("missing PEM certificate header"))?;
    let body_start = start + start_marker.len();
    let end = pem[body_start..]
        .find(end_marker)
        .ok_or(Error::InvalidArgument("missing PEM certificate footer"))?;
    let b64: String = pem[body_start..body_start + end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64.is_empty() || b64.len() > 32 * 1024 {
        return Err(Error::InvalidArgument("invalid PEM certificate size"));
    }
    let der = STANDARD
        .decode(b64)
        .map_err(|_| Error::InvalidArgument("invalid base64 certificate"))?;
    let (_, cert_body) = der_tlv(&der, 0x30)?;
    let (_, tbs_body) = der_tlv(cert_body, 0x30)?;
    let mut rest = tbs_body;
    if rest.first() == Some(&0xA0) {
        let (after, _) = der_any(rest)?;
        rest = after;
    }
    for _ in 0..5 {
        let (after, _) = der_any(rest)?;
        rest = after;
    }
    let (_, spki_body) = der_tlv(rest, 0x30)?;
    let (spki_rest, alg_body) = der_tlv(spki_body, 0x30)?;
    let (_, oid_bytes) = der_tlv(alg_body, 0x06)?;
    let (_, bit_string) = der_tlv(spki_rest, 0x03)?;
    if bit_string.is_empty() || bit_string[0] != 0 {
        return Err(Error::InvalidArgument("invalid SPKI bit string"));
    }
    let key_bytes = bit_string[1..].to_vec();
    // OID 1.2.840.113549.1.1.1 (rsaEncryption)
    const RSA_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
    // OID 1.2.840.10045.2.1 (ecPublicKey)
    const EC_OID: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
    let alg = if oid_bytes == RSA_OID {
        PublicKeyAlgorithm::RsaSha256
    } else if oid_bytes == EC_OID {
        PublicKeyAlgorithm::EcdsaP256Sha256
    } else {
        return Err(Error::InvalidArgument(
            "unsupported SAML certificate key algorithm (use RSA or P-256)",
        ));
    };
    Ok(CertPublicKey { alg, key_bytes })
}

fn der_any(input: &[u8]) -> Result<(&[u8], &[u8])> {
    if input.len() < 2 {
        return Err(Error::InvalidArgument("truncated DER element"));
    }
    der_tlv(input, input[0])
}

fn der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        return Err(Error::InvalidArgument("unexpected DER tag"));
    }
    let first_len = input[1];
    let (len, offset) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7F) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(Error::InvalidArgument("invalid DER length"));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | b as usize;
        }
        (len, 2 + count)
    };
    let end = offset
        .checked_add(len)
        .filter(|e| *e <= input.len())
        .ok_or(Error::InvalidArgument("truncated DER payload"))?;
    Ok((&input[end..], &input[offset..end]))
}

/// Verify enveloped XMLDSig signature on either an Assertion or an enclosing Response.
pub(crate) fn verify_signed_element(target: &Element, cert_key: &CertPublicKey) -> Result<()> {
    let signature = target.find_local("Signature").ok_or(Error::Unauthorized)?;
    let signed_info = signature
        .find_local("SignedInfo")
        .ok_or(Error::Unauthorized)?;
    let sig_method = signed_info
        .find_local("SignatureMethod")
        .and_then(|el| el.attr("Algorithm"))
        .ok_or(Error::Unauthorized)?;
    let reference = signed_info
        .find_local("Reference")
        .ok_or(Error::Unauthorized)?;
    let uri = reference.attr("URI").ok_or(Error::Unauthorized)?;
    let target_id = target.attr("ID").ok_or(Error::Unauthorized)?;
    if uri != format!("#{target_id}") {
        return Err(Error::Unauthorized);
    }

    let mut inclusive_prefixes = BTreeSet::new();
    let mut enveloped_ok = false;
    if let Some(transforms) = reference.find_local("Transforms") {
        for t in transforms.children_elements() {
            if t.local == "Transform" {
                let alg = t.attr("Algorithm").unwrap_or("");
                if alg == "http://www.w3.org/2000/09/xmldsig#enveloped-signature" {
                    enveloped_ok = true;
                } else if alg == "http://www.w3.org/2001/10/xml-exc-c14n#"
                    && let Some(inc) = t.find_local("InclusiveNamespaces")
                    && let Some(list) = inc.attr("PrefixList")
                {
                    for p in list.split_whitespace() {
                        inclusive_prefixes.insert(if p == "#default" {
                            String::new()
                        } else {
                            p.to_owned()
                        });
                    }
                }
            }
        }
    }
    if !enveloped_ok {
        return Err(Error::Unauthorized);
    }

    let digest_alg = reference
        .find_local("DigestMethod")
        .and_then(|el| el.attr("Algorithm"))
        .ok_or(Error::Unauthorized)?;
    if digest_alg != "http://www.w3.org/2001/04/xmlenc#sha256" {
        return Err(Error::Unauthorized);
    }
    let expected_digest_b64: String = reference
        .find_local("DigestValue")
        .ok_or(Error::Unauthorized)?
        .text()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let expected_digest = STANDARD
        .decode(expected_digest_b64)
        .map_err(|_| Error::Unauthorized)?;

    let c14n_target = canonicalize_exc_c14n(target, true, &inclusive_prefixes);
    let actual_digest = Sha256::digest(c14n_target.as_bytes());
    if expected_digest.len() != actual_digest.len()
        || !constant_time_eq(&expected_digest, actual_digest.as_slice())
    {
        return Err(Error::Unauthorized);
    }

    let mut si_prefixes = BTreeSet::new();
    if let Some(c14n) = signed_info.find_local("CanonicalizationMethod")
        && let Some(inc) = c14n.find_local("InclusiveNamespaces")
        && let Some(list) = inc.attr("PrefixList")
    {
        for p in list.split_whitespace() {
            si_prefixes.insert(if p == "#default" {
                String::new()
            } else {
                p.to_owned()
            });
        }
    }
    let c14n_signed_info = canonicalize_exc_c14n(signed_info, false, &si_prefixes);

    let sig_b64: String = signature
        .find_local("SignatureValue")
        .ok_or(Error::Unauthorized)?
        .text()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let sig_bytes = STANDARD.decode(sig_b64).map_err(|_| Error::Unauthorized)?;

    let verifier_alg: &dyn ring::signature::VerificationAlgorithm =
        match (&cert_key.alg, sig_method) {
            (
                PublicKeyAlgorithm::RsaSha256,
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            ) => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            (
                PublicKeyAlgorithm::EcdsaP256Sha256,
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            ) => &ring::signature::ECDSA_P256_SHA256_ASN1,
            _ => return Err(Error::Unauthorized),
        };
    let pub_key = ring::signature::UnparsedPublicKey::new(verifier_alg, &cert_key.key_bytes);
    pub_key
        .verify(c14n_signed_info.as_bytes(), &sig_bytes)
        .map_err(|_| Error::Unauthorized)
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn escape_xml_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_text_escaped(value, &mut out);
    out
}

pub(crate) fn escape_xml_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_attr_escaped(value, &mut out);
    out
}
