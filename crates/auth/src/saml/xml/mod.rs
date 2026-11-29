//! Bounded, XXE-proof XML parser, Exclusive C14N canonicalizer, and X.509 XMLDSig verifier.

mod c14n;
mod dsig;

pub(crate) use c14n::{escape_xml_attr, escape_xml_text};
pub(crate) use dsig::{constant_time_eq, parse_x509_pem, verify_signed_element};

use model::{Error, Result};
use std::collections::BTreeMap;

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

    pub fn count_children_local(&self, local: &str) -> usize {
        self.children_elements()
            .filter(|el| el.local == local)
            .count()
    }

    pub fn count_descendants_local(&self, local: &str) -> usize {
        self.children_elements()
            .map(|el| usize::from(el.local == local) + el.count_descendants_local(local))
            .sum()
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
