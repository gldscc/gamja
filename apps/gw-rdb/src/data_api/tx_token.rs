//! Stateless HMAC-SHA256-authenticated RDS Data API `transactionId` token codec.
//!
//! Encodes `(tx_id, cluster, database, schema, user, node_hint)` into a self-contained,
//! tamper-proof `tx-<base64url(payload)>.<hex(hmac_sha256)>` token authenticated with a
//! cluster-shared key derived from `auth::Authority::derive_domain_key`, allowing any
//! stateless `gamja-gw-rdb` replica to execute, batch, commit, or roll back any transaction
//! with zero pod-local RAM state.

use super::error::DataApiError;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::rdb::RdbTxId;
use model::{
    binary::{BinaryReader, BinaryWriter, Endian},
    crypto::{ct_eq, hmac_sha256},
    hex::{decode_array_exact, encode as hex_encode},
};

/// Domain separator for deriving the cluster-shared RDS Data API transaction token HMAC key.
pub const TX_TOKEN_DOMAIN: &[u8] = b"gamja-gw-rdb:data-api:tx-token:v1";

const TOKEN_PREFIX: &str = "tx-";
const TOKEN_VERSION: u8 = 1;
const MAX_TOKEN_CHARS: usize = 2048;
const MAX_FIELD_BYTES: usize = 256;

/// Self-contained stateless transaction metadata carried inside an authenticated `transactionId`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatelessTxToken {
    pub tx_id: RdbTxId,
    pub cluster: String,
    pub database: String,
    pub schema: String,
    pub user: String,
    pub node_hint: String,
}

fn write_str(w: &mut BinaryWriter, s: &str) -> std::result::Result<(), DataApiError> {
    w.write_bytes_u16(
        s.as_bytes(),
        MAX_FIELD_BYTES,
        "rdb_tx_token_field",
        Endian::Big,
    )
    .map_err(|_| DataApiError::bad_request("transaction token metadata field exceeds limit"))
}

fn read_str(r: &mut BinaryReader<'_>) -> std::result::Result<String, DataApiError> {
    let bytes = r
        .read_bytes_u16(MAX_FIELD_BYTES, "rdb_tx_token_field", Endian::Big)
        .map_err(|_| DataApiError::bad_request("malformed stateless transactionId payload"))?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| DataApiError::bad_request("invalid UTF-8 in transactionId payload"))
}

/// Encode and HMAC-SHA256-authenticate `token` into an opaque `tx-...` string.
pub fn encode_tx_token(
    key: &[u8; 32],
    token: &StatelessTxToken,
) -> std::result::Result<String, DataApiError> {
    let mut w = BinaryWriter::with_capacity(96);
    w.write_u8(TOKEN_VERSION);
    w.write_u64_be(token.tx_id.get());
    write_str(&mut w, &token.cluster)?;
    write_str(&mut w, &token.database)?;
    write_str(&mut w, &token.schema)?;
    write_str(&mut w, &token.user)?;
    write_str(&mut w, &token.node_hint)?;
    let payload = w.into_bytes();
    let mac = hmac_sha256(key, &payload);
    Ok(format!(
        "{TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(&payload),
        hex_encode(&mac)
    ))
}

/// Verify HMAC-SHA256 in constant time, decode `raw`, and assert it targets `expected_cluster`.
pub fn decode_tx_token(
    key: &[u8; 32],
    raw: &str,
    expected_cluster: &str,
) -> std::result::Result<StatelessTxToken, DataApiError> {
    if raw.len() > MAX_TOKEN_CHARS {
        return Err(DataApiError::bad_request(
            "transactionId exceeds max length",
        ));
    }
    let Some(body) = raw.strip_prefix(TOKEN_PREFIX) else {
        return Err(DataApiError::bad_request(format!(
            "invalid transactionId '{raw}'"
        )));
    };
    let Some((payload_b64, mac_hex)) = body.split_once('.') else {
        return Err(DataApiError::bad_request(format!(
            "invalid transactionId '{raw}'"
        )));
    };
    let supplied_mac = decode_array_exact::<32>(mac_hex, "invalid transactionId MAC")
        .map_err(|_| DataApiError::bad_request("invalid transactionId signature"))?;
    let payload = URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .map_err(|_| DataApiError::bad_request("invalid transactionId encoding"))?;
    let expected_mac = hmac_sha256(key, &payload);
    if !ct_eq(&expected_mac, &supplied_mac) {
        return Err(DataApiError::bad_request(
            "transactionId authentication failed",
        ));
    }

    let mut r = BinaryReader::new(&payload, "rdb_tx_token");
    let version = r
        .read_u8()
        .map_err(|_| DataApiError::bad_request("truncated transactionId payload"))?;
    if version != TOKEN_VERSION {
        return Err(DataApiError::bad_request(
            "unsupported transactionId version",
        ));
    }
    let tx_id = RdbTxId(
        r.read_u64_be()
            .map_err(|_| DataApiError::bad_request("truncated transactionId tx_id"))?,
    );
    let cluster = read_str(&mut r)?;
    let database = read_str(&mut r)?;
    let schema = read_str(&mut r)?;
    let user = read_str(&mut r)?;
    let node_hint = read_str(&mut r)?;
    r.finish()
        .map_err(|_| DataApiError::bad_request("trailing bytes in transactionId payload"))?;

    if cluster != expected_cluster {
        return Err(DataApiError::bad_request(
            "transactionId does not belong to target cluster",
        ));
    }
    Ok(StatelessTxToken {
        tx_id,
        cluster,
        database,
        schema,
        user,
        node_hint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stateless_tx_token_roundtrips_and_rejects_tamper_wrong_key_and_wrong_cluster() {
        let key = [0x42u8; 32];
        let sample = StatelessTxToken {
            tx_id: RdbTxId(99),
            cluster: "default".into(),
            database: "appdb".into(),
            schema: "analytics".into(),
            user: "svc_user".into(),
            node_hint: "agent-01".into(),
        };
        let encoded = encode_tx_token(&key, &sample).expect("encode");
        assert!(encoded.starts_with("tx-"));

        let decoded = decode_tx_token(&key, &encoded, "default").expect("decode");
        assert_eq!(decoded, sample);

        // Wrong cluster must fail closed.
        assert!(decode_tx_token(&key, &encoded, "other-cluster").is_err());

        // Wrong HMAC key must fail closed.
        assert!(decode_tx_token(&[0x99u8; 32], &encoded, "default").is_err());

        // Tampered signature must fail closed.
        let mut bad_sig = encoded.clone();
        let last = bad_sig.pop().unwrap();
        bad_sig.push(if last == 'a' { 'b' } else { 'a' });
        assert!(decode_tx_token(&key, &bad_sig, "default").is_err());

        // Plain unsigned "tx-99" must fail closed.
        assert!(decode_tx_token(&key, "tx-99", "default").is_err());
    }
}
