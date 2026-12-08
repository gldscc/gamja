#![forbid(unsafe_code)]
//! Sealed binary codec and `_gamja.shield.quarantine` key/item builders for [`QuarantinedPrincipal`].

use super::types::{
    MAX_SHIELD_ID_BYTES, MAX_SHIELD_TEXT_BYTES, QuarantineTarget, QuarantinedPrincipal,
};
use model::{
    Result,
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};

/// Partition key value in `_gamja.shield.quarantine` (`(scope, principal_id)`).
pub const SHIELD_QUARANTINE_SCOPE: &str = "active";

/// Sealed frame magic for [`QuarantinedPrincipal`] rows in `_gamja.shield.quarantine`.
pub const SHIELD_QUARANTINE_MAGIC: &[u8; 6] = &Magic::ShieldQuarantineRecord.as_6();

const CODEC_VERSION: u16 = 1;
const ENDIAN: Endian = Endian::Little;

/// Encode a validated [`QuarantinedPrincipal`] into a BLAKE3-sealed binary frame (`GJSHQ1`).
pub fn encode_quarantined_principal(record: &QuarantinedPrincipal) -> Result<Vec<u8>> {
    record.validate()?;
    seal_versioned_frame(SHIELD_QUARANTINE_MAGIC, CODEC_VERSION, ENDIAN, 160, |w| {
        w.write_str_u16(
            &record.target.principal_id,
            MAX_SHIELD_ID_BYTES,
            "quarantine_principal_id",
            ENDIAN,
        )?;
        w.write_str_u16(
            &record.target.reason,
            MAX_SHIELD_TEXT_BYTES,
            "quarantine_reason",
            ENDIAN,
        )?;
        w.write_opt_str_u16(
            record.target.worm_lock_id.as_deref(),
            MAX_SHIELD_ID_BYTES,
            "quarantine_worm_lock_id",
            ENDIAN,
        )?;
        w.write_str_u16(
            &record.incident_id,
            MAX_SHIELD_ID_BYTES,
            "quarantine_incident_id",
            ENDIAN,
        )?;
        w.write_u64(record.quarantined_at_ms, ENDIAN);
        w.write_str_u16(
            &record.quarantined_by,
            MAX_SHIELD_ID_BYTES,
            "quarantined_by",
            ENDIAN,
        )?;
        Ok(())
    })
}

/// Decode and validate a BLAKE3-sealed [`QuarantinedPrincipal`] binary frame (`GJSHQ1`).
pub fn decode_quarantined_principal(bytes: &[u8]) -> Result<QuarantinedPrincipal> {
    let mut r = open_sealed_frame(
        bytes,
        SHIELD_QUARANTINE_MAGIC,
        CODEC_VERSION,
        ENDIAN,
        "shield quarantine record",
    )?;
    let principal_id = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "quarantine_principal_id", ENDIAN)?
        .to_owned();
    let reason = r
        .read_str_u16(MAX_SHIELD_TEXT_BYTES, "quarantine_reason", ENDIAN)?
        .to_owned();
    let worm_lock_id = r
        .read_opt_str_u16(MAX_SHIELD_ID_BYTES, "quarantine_worm_lock_id", ENDIAN)?
        .map(str::to_owned);
    let incident_id = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "quarantine_incident_id", ENDIAN)?
        .to_owned();
    let quarantined_at_ms = r.read_u64(ENDIAN)?;
    let quarantined_by = r
        .read_str_u16(MAX_SHIELD_ID_BYTES, "quarantined_by", ENDIAN)?
        .to_owned();
    r.finish()?;
    let record = QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id,
            reason,
            worm_lock_id,
        },
        incident_id,
        quarantined_at_ms,
        quarantined_by,
    };
    record.validate()?;
    Ok(record)
}

/// Canonical `(scope = "active", principal_id)` key for `_gamja.shield.quarantine`.
#[cfg(feature = "table")]
pub fn quarantine_record_key(principal_id: &str) -> crate::table::TableKey {
    crate::table::TableKey {
        pk: crate::table::KeyScalar::String(SHIELD_QUARANTINE_SCOPE.to_owned()),
        sk: Some(crate::table::KeyScalar::String(principal_id.to_owned())),
    }
}

/// Canonical `_gamja.shield.quarantine` item storing a sealed binary `GJSHQ1` record payload.
#[cfg(feature = "table")]
pub fn quarantine_record_item(
    record: &QuarantinedPrincipal,
    ttl_secs: Option<u64>,
) -> Result<crate::table::Item> {
    use crate::table::AttributeValue;
    let raw = encode_quarantined_principal(record)?;
    let mut item = std::collections::BTreeMap::from([
        (
            "scope".to_owned(),
            AttributeValue::S(SHIELD_QUARANTINE_SCOPE.to_owned()),
        ),
        (
            "principal_id".to_owned(),
            AttributeValue::S(record.target.principal_id.clone()),
        ),
        ("record".to_owned(), AttributeValue::B(raw)),
    ]);
    if let Some(ttl) = ttl_secs {
        item.insert("ttl_secs".to_owned(), AttributeValue::N(ttl.to_string()));
    }
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn quarantine_record_sealed_binary_codec_contract() {
        let sample = QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: "user:mallory".into(),
                reason: "ransomware entropy burst".into(),
                worm_lock_id: Some("worm-lock-42".into()),
            },
            incident_id: "inc-2026-0001".into(),
            quarantined_at_ms: 1_700_000_123_456,
            quarantined_by: "controller".into(),
        };
        assert_codec_contract(
            &sample,
            encode_quarantined_principal,
            decode_quarantined_principal,
        );
        assert_rejects_legacy_json(decode_quarantined_principal);

        // Also prove legacy JSON of the exact record fails closed with Corruption.
        let json_bytes = serde_json::to_vec(&sample).unwrap();
        assert!(matches!(
            decode_quarantined_principal(&json_bytes),
            Err(model::Error::Corruption(_))
        ));
    }
}
