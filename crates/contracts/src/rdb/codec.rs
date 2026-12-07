//! BLAKE3-sealed binary wire codec (`GJRDB1`) for internal `:7000` `/v1/rdb/*` RPC frames.

use super::types::{RdbRequest, RdbResponse};
use model::{
    Error, Result,
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Deserialize, Serialize};

/// 6-byte magic header prefixing every internal RDB binary wire frame (`GJRDB1`).
pub const RDB_WIRE_MAGIC: &[u8; 6] = &Magic::RdbRpcV1.as_6();

const RDB_WIRE_VERSION: u16 = 1;

/// Maximum encoded RDB RPC frame size (`24 MiB`, accommodating COPY and large TOAST rows).
pub const MAX_RDB_WIRE_FRAME_BYTES: usize = 24 * 1024 * 1024;

fn encode_sealed<T: Serialize>(kind: u8, value: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| Error::InvalidArgument(format!("rdb encode error: {e}").into()))?;
    if payload.len() > MAX_RDB_WIRE_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            "rdb RPC frame exceeds 24 MiB limit".into(),
        ));
    }
    seal_versioned_frame(
        RDB_WIRE_MAGIC,
        RDB_WIRE_VERSION,
        Endian::Big,
        1usize.saturating_add(4).saturating_add(payload.len()),
        |w| {
            w.write_u8(kind);
            w.write_bytes_u32(&payload, MAX_RDB_WIRE_FRAME_BYTES, "rdb_rpc", Endian::Big)
        },
    )
}

fn decode_sealed<T: for<'de> Deserialize<'de>>(bytes: &[u8], expected_kind: u8) -> Result<T> {
    if bytes.len() > MAX_RDB_WIRE_FRAME_BYTES {
        return Err(Error::corruption("rdb RPC frame exceeds 24 MiB limit"));
    }
    let mut r = open_sealed_frame(
        bytes,
        RDB_WIRE_MAGIC,
        RDB_WIRE_VERSION,
        Endian::Big,
        "rdb_rpc",
    )?;
    let kind = r.read_u8()?;
    if kind != expected_kind {
        return Err(Error::corruption("unexpected rdb RPC frame kind"));
    }
    let payload = r.read_bytes_u32(MAX_RDB_WIRE_FRAME_BYTES, "rdb_rpc", Endian::Big)?;
    r.finish()?;
    serde_json::from_slice(payload)
        .map_err(|e| Error::Corruption(format!("corrupt rdb RPC payload: {e}").into()))
}

/// Encode an [`RdbRequest`] into a BLAKE3-sealed `GJRDB1` binary wire frame.
pub fn encode_rdb_request(req: &RdbRequest) -> Result<Vec<u8>> {
    encode_sealed(1, req)
}

/// Decode and BLAKE3-verify a `GJRDB1`-framed [`RdbRequest`].
pub fn decode_rdb_request(bytes: &[u8]) -> Result<RdbRequest> {
    decode_sealed(bytes, 1)
}

/// Encode an [`RdbResponse`] into a BLAKE3-sealed `GJRDB1` binary wire frame.
pub fn encode_rdb_response(resp: &RdbResponse) -> Result<Vec<u8>> {
    encode_sealed(2, resp)
}

/// Decode and BLAKE3-verify a `GJRDB1`-framed [`RdbResponse`].
pub fn decode_rdb_response(bytes: &[u8]) -> Result<RdbResponse> {
    decode_sealed(bytes, 2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdb::{
        RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbError, RdbQueryResult, RdbRow,
        RdbSessionContext, RdbTxId, RdbValue,
    };
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn rdb_wire_codec_satisfies_sealed_contract_and_rejects_json() {
        let req = RdbRequest::ExecuteStatement {
            session: RdbSessionContext::default(),
            sql: "SELECT id, vec <-> $1 FROM docs WHERE score > $2".into(),
            params: vec![
                RdbValue::Vector(vec![0.1, 0.2, 0.3]),
                RdbValue::Float8(0.75),
                RdbValue::Array(vec![RdbValue::Int4(1), RdbValue::Text("a".into())]),
            ],
        };
        assert_sealed_codec_contract(
            &req,
            Magic::RdbRpcV1,
            encode_rdb_request,
            decode_rdb_request,
        );
        assert_rejects_legacy_json(decode_rdb_request);

        let resp_ok = RdbResponse::Query(RdbQueryResult {
            columns: vec![
                RdbColumnMeta::simple("id", RdbColumnType::Int8, false),
                RdbColumnMeta::simple("emb", RdbColumnType::Vector(Some(3)), true),
            ],
            rows: vec![RdbRow {
                values: vec![RdbValue::Int8(42), RdbValue::Vector(vec![1.0, 2.0, 3.0])],
            }],
            command_tag: RdbCommandTag::Select(1),
            rows_affected: 1,
            tx_id: Some(RdbTxId(7)),
        });
        assert_sealed_codec_contract(
            &resp_ok,
            Magic::RdbRpcV1,
            encode_rdb_response,
            decode_rdb_response,
        );
        assert_rejects_legacy_json(decode_rdb_response);

        let resp_err = RdbResponse::RdbErr(RdbError::unique_violation("duplicate key"));
        assert_sealed_codec_contract(
            &resp_err,
            Magic::RdbRpcV1,
            encode_rdb_response,
            decode_rdb_response,
        );
    }
}
