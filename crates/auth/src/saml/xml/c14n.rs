use super::{Element, Node};
use std::collections::{BTreeMap, BTreeSet};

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
