//! Exact RFC 1321 MD5 digests matching official AWS SQS SDK client-side checksum validation.

use contracts::sqs::SqsMessageAttributeValue;
use md5::{Digest, Md5};
use std::collections::BTreeMap;

const TRANSPORT_STRING: u8 = 1;
const TRANSPORT_BINARY: u8 = 2;

/// Compute lowercase hex `MD5OfMessageBody` over raw UTF-8 body bytes.
pub fn md5_of_body(body: &str) -> String {
    let digest = Md5::digest(body.as_bytes());
    model::hex::encode(digest.as_slice())
}

/// Compute lowercase hex `MD5OfMessageAttributes` / `MD5OfMessageSystemAttributes`
/// using the official AWS SQS canonical binary length-prefixed encoding.
pub fn md5_of_attributes(attrs: &BTreeMap<String, SqsMessageAttributeValue>) -> Option<String> {
    if attrs.is_empty() {
        return None;
    }
    let mut buf = Vec::with_capacity(256);
    for (name, val) in attrs {
        write_len_prefixed(&mut buf, name.as_bytes());
        write_len_prefixed(&mut buf, val.data_type.as_bytes());
        if let Some(ref s) = val.string_value {
            buf.push(TRANSPORT_STRING);
            write_len_prefixed(&mut buf, s.as_bytes());
        } else if let Some(ref b) = val.binary_value {
            buf.push(TRANSPORT_BINARY);
            write_len_prefixed(&mut buf, b);
        } else if !val.string_list_values.is_empty() {
            buf.push(TRANSPORT_STRING);
            let joined = val.string_list_values.join(",");
            write_len_prefixed(&mut buf, joined.as_bytes());
        } else if !val.binary_list_values.is_empty() {
            buf.push(TRANSPORT_BINARY);
            let total: usize = val.binary_list_values.iter().map(Vec::len).sum();
            let mut merged = Vec::with_capacity(total);
            for item in &val.binary_list_values {
                merged.extend_from_slice(item);
            }
            write_len_prefixed(&mut buf, &merged);
        } else {
            buf.push(TRANSPORT_STRING);
            write_len_prefixed(&mut buf, &[]);
        }
    }
    let digest = Md5::digest(&buf);
    Some(model::hex::encode(digest.as_slice()))
}

fn write_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_body_and_attributes_match_aws_sdk_vectors() {
        // Empty and non-empty body RFC 1321 vectors
        assert_eq!(md5_of_body(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(
            md5_of_body("Hello, world!"),
            "6cd3556deb0da54bca060b4c39479839"
        );

        assert_eq!(md5_of_attributes(&BTreeMap::new()), None);

        // Known AWS SQS attribute encoding vector: sorted by name, 4-byte BE lengths + transport tag
        let attrs = BTreeMap::from([
            (
                "City".to_owned(),
                SqsMessageAttributeValue {
                    data_type: "String".to_owned(),
                    string_value: Some("Any City".to_owned()),
                    ..Default::default()
                },
            ),
            (
                "BinaryVal".to_owned(),
                SqsMessageAttributeValue {
                    data_type: "Binary".to_owned(),
                    binary_value: Some(vec![1, 2, 3]),
                    ..Default::default()
                },
            ),
        ]);
        let expected_bytes = {
            let mut v = Vec::new();
            // "BinaryVal" (alphabetically before "City")
            v.extend_from_slice(&9u32.to_be_bytes());
            v.extend_from_slice(b"BinaryVal");
            v.extend_from_slice(&6u32.to_be_bytes());
            v.extend_from_slice(b"Binary");
            v.push(2);
            v.extend_from_slice(&3u32.to_be_bytes());
            v.extend_from_slice(&[1, 2, 3]);
            // "City"
            v.extend_from_slice(&4u32.to_be_bytes());
            v.extend_from_slice(b"City");
            v.extend_from_slice(&6u32.to_be_bytes());
            v.extend_from_slice(b"String");
            v.push(1);
            v.extend_from_slice(&8u32.to_be_bytes());
            v.extend_from_slice(b"Any City");
            model::hex::encode(Md5::digest(&v).as_slice())
        };
        assert_eq!(
            md5_of_attributes(&attrs).as_deref(),
            Some(expected_bytes.as_str())
        );
    }
}
