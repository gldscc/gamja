//! Index specification parsers for `gamja table vector create`.

use contracts::table::{
    AttributeType, DistanceMetric, KeyAttribute, MultiVectorIndexSpec, PayloadFieldType,
    PayloadIndexSpec, QuantizationKind, SparseIndexSpec, SparseMetric, SparseTokenizerMode,
    VectorIndexSpec,
};
use model::{Error, Result};
use std::ffi::OsString;

pub(super) fn next_arg<'a>(args: &'a [OsString], idx: usize, flag: &str) -> Result<&'a OsString> {
    args.get(idx + 1).ok_or(match flag {
        "--table-id" => Error::InvalidArgument("--table-id requires a positive integer"),
        "--pk" => Error::InvalidArgument("--pk requires <attr[:string|number|binary]>"),
        "--sk" => Error::InvalidArgument("--sk requires <attr[:string|number|binary]>"),
        "--partitions" => Error::InvalidArgument("--partitions requires a positive integer"),
        "--dense" => {
            Error::InvalidArgument("--dense requires <name:attr:dim[:metric][:quant][:nlist]>")
        }
        "--sparse" => Error::InvalidArgument("--sparse requires <name:attr[:metric][:tokenizer]>"),
        "--payload" => {
            Error::InvalidArgument("--payload requires <name:attr:keyword|numeric|bool|tagset>")
        }
        "--multivec" => {
            Error::InvalidArgument("--multivec requires <name:attr:dim[:metric][:comp]>")
        }
        _ => Error::InvalidArgument("missing flag argument value"),
    })
}

pub(super) fn parse_key_attr(raw: &str) -> Result<KeyAttribute> {
    let (name, kind_raw) = match raw.split_once(':') {
        Some((n, k)) => (n, k),
        None => (raw, "string"),
    };
    let kind = match kind_raw.trim().to_ascii_lowercase().as_str() {
        "string" | "s" => AttributeType::String,
        "number" | "n" => AttributeType::Number,
        "binary" | "b" => AttributeType::Binary,
        _ => {
            return Err(Error::InvalidArgument(
                "invalid key attribute type (expected string, number, or binary)",
            ));
        }
    };
    Ok(KeyAttribute {
        name: name.trim().to_owned(),
        kind,
    })
}

pub(super) fn parse_dense_spec(raw: &str) -> Result<VectorIndexSpec> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() < 3 || parts.len() > 6 {
        return Err(Error::InvalidArgument(
            "dense spec must be <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4][:nlist]>",
        ));
    }
    let dimension = parts[2]
        .parse::<u16>()
        .map_err(|_| Error::InvalidArgument("dense spec dimension must be u16"))?;
    let metric = parts
        .get(3)
        .copied()
        .map(parse_metric)
        .transpose()?
        .unwrap_or(DistanceMetric::Cosine);
    let quantization = parts
        .get(4)
        .copied()
        .map(parse_quant)
        .transpose()?
        .unwrap_or(QuantizationKind::Int8Scalar);
    let nlist = parts
        .get(5)
        .copied()
        .map(|s| {
            s.parse::<u16>()
                .map_err(|_| Error::InvalidArgument("invalid nlist"))
        })
        .transpose()?
        .unwrap_or(16);
    Ok(VectorIndexSpec {
        name: parts[0].to_owned(),
        vector_attr: parts[1].to_owned(),
        dimension,
        metric,
        quantization,
        nlist,
    })
}

pub(super) fn parse_sparse_spec(raw: &str) -> Result<SparseIndexSpec> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() < 2 || parts.len() > 6 {
        return Err(Error::InvalidArgument(
            "sparse spec must be <name:attr[:bm25|dot][:unicode|pretokenized][:k1_millis:b_millis]>",
        ));
    }
    let metric_tag = parts.get(2).copied().unwrap_or("bm25").to_ascii_lowercase();
    let tok_tag = parts
        .get(3)
        .copied()
        .unwrap_or("unicode")
        .to_ascii_lowercase();
    let tokenizer = match tok_tag.as_str() {
        "unicode" | "cjk" | "text" | "unicode_word_cjk_2gram" => {
            SparseTokenizerMode::UnicodeWordCjk2Gram
        }
        "pretokenized" | "sparse" | "pre_tokenized_sparse" => {
            SparseTokenizerMode::PreTokenizedSparse
        }
        _ => {
            return Err(Error::InvalidArgument(
                "invalid sparse tokenizer (expected unicode or pretokenized)",
            ));
        }
    };
    let metric = match metric_tag.as_str() {
        "bm25" => {
            let k1_millis = parts
                .get(4)
                .copied()
                .map(|s| {
                    s.parse::<u16>()
                        .map_err(|_| Error::InvalidArgument("invalid k1_millis"))
                })
                .transpose()?
                .unwrap_or(1200);
            let b_millis = parts
                .get(5)
                .copied()
                .map(|s| {
                    s.parse::<u16>()
                        .map_err(|_| Error::InvalidArgument("invalid b_millis"))
                })
                .transpose()?
                .unwrap_or(750);
            SparseMetric::Bm25 {
                k1_millis,
                b_millis,
            }
        }
        "dot" | "dot_product" | "dotproduct" => SparseMetric::DotProduct,
        _ => {
            return Err(Error::InvalidArgument(
                "invalid sparse metric (expected bm25 or dot)",
            ));
        }
    };
    Ok(SparseIndexSpec {
        name: parts[0].to_owned(),
        attribute: parts[1].to_owned(),
        metric,
        tokenizer,
    })
}

pub(super) fn parse_payload_spec(raw: &str) -> Result<PayloadIndexSpec> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 3 {
        return Err(Error::InvalidArgument(
            "payload spec must be <name:attr:keyword|numeric|bool|tagset>",
        ));
    }
    let field_type = match parts[2].trim().to_ascii_lowercase().as_str() {
        "keyword" => PayloadFieldType::Keyword,
        "numeric" | "number" => PayloadFieldType::Numeric,
        "bool" | "boolean" => PayloadFieldType::Bool,
        "tagset" | "tag_set" => PayloadFieldType::TagSet,
        _ => {
            return Err(Error::InvalidArgument(
                "invalid payload field type (expected keyword, numeric, bool, or tagset)",
            ));
        }
    };
    Ok(PayloadIndexSpec {
        name: parts[0].to_owned(),
        attribute: parts[1].to_owned(),
        field_type,
    })
}

pub(super) fn parse_multivec_spec(raw: &str) -> Result<MultiVectorIndexSpec> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() < 3 || parts.len() > 5 {
        return Err(Error::InvalidArgument(
            "multivec spec must be <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4]>",
        ));
    }
    let dimensions = parts[2]
        .parse::<u16>()
        .map_err(|_| Error::InvalidArgument("multivec dimensions must be u16"))?;
    let metric = parts
        .get(3)
        .copied()
        .map(parse_metric)
        .transpose()?
        .unwrap_or(DistanceMetric::Dot);
    let compression = parts
        .get(4)
        .copied()
        .map(parse_quant)
        .transpose()?
        .unwrap_or(QuantizationKind::RaBitQ4);
    Ok(MultiVectorIndexSpec {
        name: parts[0].to_owned(),
        attribute: parts[1].to_owned(),
        dimensions,
        metric,
        compression,
    })
}

fn parse_metric(raw: &str) -> Result<DistanceMetric> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cosine" => Ok(DistanceMetric::Cosine),
        "dot" => Ok(DistanceMetric::Dot),
        "l2" => Ok(DistanceMetric::L2),
        _ => Err(Error::InvalidArgument(
            "invalid metric (expected cosine, dot, or l2)",
        )),
    }
}

fn parse_quant(raw: &str) -> Result<QuantizationKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "float32" | "exactf32" | "f32" => Ok(QuantizationKind::Float32),
        "float16" | "f16" => Ok(QuantizationKind::Float16),
        "int8" | "int8scalar" => Ok(QuantizationKind::Int8Scalar),
        "rabitq4" => Ok(QuantizationKind::RaBitQ4),
        _ => Err(Error::InvalidArgument(
            "invalid quantization/compression (expected float32, float16, int8, or rabitq4)",
        )),
    }
}
