//! Binary document payload codec and attribute extractor.

use contracts::table::{AttributeValue, Item, PayloadFieldType, PayloadValue, TableSchema};
use model::{
    Error, Result,
    binary::{ByteCursor, Magic},
};

const PAYLOAD_DOC_MAGIC: &[u8; 6] = &Magic::TablePayloadDoc.as_6();
const TAG_KW: u8 = 1;
const TAG_NUM: u8 = 2;
const TAG_BOOL: u8 = 3;
const TAG_TAGS: u8 = 4;

fn write_str_u32(out: &mut Vec<u8>, s: &str, msg: &'static str) -> Result<()> {
    let len = u32::try_from(s.len()).map_err(|_| Error::InvalidArgument(msg.into()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_str_u32(cur: &mut ByteCursor<'_>, msg: &'static str) -> Result<String> {
    let len = cur.read_u32_le()? as usize;
    read_utf8(cur, len, msg)
}

fn read_utf8(cur: &mut ByteCursor<'_>, len: usize, msg: &'static str) -> Result<String> {
    std::str::from_utf8(cur.read_slice(len)?)
        .map(str::to_owned)
        .map_err(|_| Error::corruption(msg))
}

/// Encodes indexed payload attributes of a single document for `payload_doc/`.
pub fn encode_payload_doc(attrs: &[(String, PayloadValue)]) -> Result<Vec<u8>> {
    let count = u16::try_from(attrs.len())
        .map_err(|_| Error::InvalidArgument("payload attribute count exceeds u16".into()))?;
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(PAYLOAD_DOC_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    for (name, val) in attrs {
        let nlen = u16::try_from(name.len())
            .map_err(|_| Error::InvalidArgument("payload field name exceeds u16".into()))?;
        out.extend_from_slice(&nlen.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        match val {
            PayloadValue::Keyword(s) => {
                out.push(TAG_KW);
                write_str_u32(&mut out, s, "payload keyword exceeds u32")?;
            }
            PayloadValue::Int(i) => {
                out.push(TAG_NUM);
                out.extend_from_slice(&(*i as f64).to_le_bytes());
            }
            PayloadValue::Float(n) => {
                out.push(TAG_NUM);
                out.extend_from_slice(&n.to_le_bytes());
            }
            PayloadValue::Bool(b) => {
                out.push(TAG_BOOL);
                out.push(u8::from(*b));
            }
            PayloadValue::TagSet(tags) => {
                out.push(TAG_TAGS);
                let tc = u32::try_from(tags.len())
                    .map_err(|_| Error::InvalidArgument("payload tag count exceeds u32".into()))?;
                out.extend_from_slice(&tc.to_le_bytes());
                for tag in tags {
                    write_str_u32(&mut out, tag, "payload tag exceeds u32")?;
                }
            }
        }
    }
    Ok(out)
}

/// Decodes indexed payload attributes of a single document from `payload_doc/`.
pub fn decode_payload_doc(bytes: &[u8]) -> Result<Vec<(String, PayloadValue)>> {
    if bytes.len() < 8 || &bytes[..6] != PAYLOAD_DOC_MAGIC {
        return Err(Error::corruption("invalid payload_doc header"));
    }
    let mut cur = ByteCursor::new(&bytes[6..]);
    let count = cur.read_u16_le()? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let nlen = cur.read_u16_le()? as usize;
        let name = read_utf8(&mut cur, nlen, "invalid UTF-8 in payload field name")?;
        let val = match cur.read_u8()? {
            TAG_KW => {
                PayloadValue::Keyword(read_str_u32(&mut cur, "invalid UTF-8 in payload keyword")?)
            }
            TAG_NUM => {
                let n = f64::from_le_bytes(cur.read_bytes::<8>()?);
                if !n.is_finite() {
                    return Err(Error::corruption("non-finite numeric value in payload_doc"));
                }
                PayloadValue::Float(n)
            }
            TAG_BOOL => match cur.read_u8()? {
                0 => PayloadValue::Bool(false),
                1 => PayloadValue::Bool(true),
                _ => return Err(Error::corruption("invalid bool tag in payload_doc")),
            },
            TAG_TAGS => {
                let tc = cur.read_u32_le()? as usize;
                let mut tags = Vec::with_capacity(tc.min(256));
                for _ in 0..tc {
                    tags.push(read_str_u32(&mut cur, "invalid UTF-8 in payload tag")?);
                }
                PayloadValue::TagSet(tags)
            }
            _ => return Err(Error::corruption("unknown payload value tag")),
        };
        out.push((name, val));
    }
    cur.finish()?;
    Ok(out)
}

/// Extracts typed payload attributes declared in `schema.payload_indexes` from `item`.
pub fn extract_payload_attrs(
    item: &Item,
    schema: &TableSchema,
) -> Result<Vec<(String, PayloadValue)>> {
    let mut out = Vec::new();
    for spec in &schema.payload_indexes {
        let Some(raw) = item.get(&spec.attribute) else {
            continue;
        };
        let val = match (spec.field_type, raw) {
            (PayloadFieldType::Keyword, AttributeValue::S(s)) => PayloadValue::Keyword(s.clone()),
            (PayloadFieldType::Numeric, AttributeValue::N(n)) => {
                let p = n.trim().parse::<f64>().map_err(|_| {
                    Error::InvalidArgument("numeric payload attribute is not a valid f64".into())
                })?;
                if !p.is_finite() {
                    return Err(Error::InvalidArgument(
                        "numeric payload attribute must be finite".into(),
                    ));
                }
                PayloadValue::Float(p)
            }
            (PayloadFieldType::Bool, AttributeValue::Bool(b)) => PayloadValue::Bool(*b),
            (PayloadFieldType::TagSet, AttributeValue::Ss(tags)) => {
                PayloadValue::TagSet(tags.clone())
            }
            (PayloadFieldType::TagSet, AttributeValue::L(elems)) => {
                let tags = elems
                    .iter()
                    .map(|e| match e {
                        AttributeValue::S(s) => Ok(s.clone()),
                        _ => Err(Error::InvalidArgument(
                            "TagSet list payload attribute must contain only strings".into(),
                        )),
                    })
                    .collect::<Result<Vec<_>>>()?;
                PayloadValue::TagSet(tags)
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "payload attribute type does not match PayloadIndexSpec".into(),
                ));
            }
        };
        out.push((spec.attribute.clone(), val));
    }
    Ok(out)
}
