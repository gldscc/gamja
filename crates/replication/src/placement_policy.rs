//! Single Source of Truth converter from Controller [`PlacementPolicyRecord`] to live
//! [`placement::PlacementPolicy`] evaluated by Tier 2 auto-sealing and self-healing planners.

use contracts::{
    controller::PlacementPolicyRecord,
    replication::{ErasurePolicy, ErasureScheme},
};
use model::{Error, Result};
use placement::{PlacementPolicy, TierRole};

/// Convert a Controller [`PlacementPolicyRecord`] into a validated [`PlacementPolicy`].
///
/// Conversion rules:
/// - Validates `record` (including `erasure_policy` bounds when [`ErasurePolicy::Manual`]).
/// - `failure_domain`: accepts `"zone" | "rack" | "node" | "host" | "device"` (case-insensitive)
///   and records `preferred_labels["failure_domain"] = <normalized>`.
/// - `required_zone`: requires `required_labels["zone"] = <zone>`.
/// - `preferred_media_class`: maps `"nvme"` -> [`TierRole::Hot`], `"ssd"` -> [`TierRole::Hybrid`],
///   `"hdd"` -> [`TierRole::Cold`] (non-strict preference) and records
///   `preferred_labels["media_class"] = <normalized>`.
/// - `erasure_policy`: records `preferred_labels["erasure_policy"]` as `"auto"`,
///   `"rs_<k>_<m>"`, or `"lrc_<k>_<l>_<r>"`.
pub fn placement_policy_from_record(record: &PlacementPolicyRecord) -> Result<PlacementPolicy> {
    record.validate()?;
    let mut policy = PlacementPolicy::default();

    if let Some(domain) = &record.failure_domain {
        let normalized = domain.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "zone" | "rack" | "node" | "host" | "device" => {
                policy
                    .preferred_labels
                    .insert("failure_domain".to_owned(), normalized);
            }
            _ => {
                return Err(Error::InvalidArgument(
                    format!("unsupported placement policy failure_domain '{domain}'").into(),
                ));
            }
        }
    }

    if let Some(zone) = &record.required_zone {
        let trimmed = zone.trim();
        if trimmed.is_empty() {
            return Err(Error::InvalidArgument(
                "placement policy required_zone must not be empty".into(),
            ));
        }
        policy
            .required_labels
            .insert("zone".to_owned(), trimmed.to_owned());
    }

    if let Some(media) = &record.preferred_media_class {
        let normalized = media.trim().to_ascii_lowercase();
        policy.target_tier = match normalized.as_str() {
            "nvme" => TierRole::Hot,
            "ssd" => TierRole::Hybrid,
            "hdd" => TierRole::Cold,
            _ => {
                return Err(Error::InvalidArgument(
                    format!("unsupported placement policy preferred_media_class '{media}'").into(),
                ));
            }
        };
        policy.strict_tier = false;
        policy
            .preferred_labels
            .insert("media_class".to_owned(), normalized);
    }

    let erasure_tag = match record.erasure_policy {
        ErasurePolicy::Auto => "auto".to_owned(),
        ErasurePolicy::Manual(ErasureScheme::Rs {
            data_shards,
            parity_shards,
        }) => format!("rs_{data_shards}_{parity_shards}"),
        ErasurePolicy::Manual(ErasureScheme::Lrc {
            data_shards,
            local_parities,
            global_parities,
        }) => format!("lrc_{data_shards}_{local_parities}_{global_parities}"),
    };
    policy
        .preferred_labels
        .insert("erasure_policy".to_owned(), erasure_tag);

    policy.validate()?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_record() -> PlacementPolicyRecord {
        PlacementPolicyRecord {
            policy_id: "default".to_owned(),
            ..PlacementPolicyRecord::default()
        }
    }

    #[test]
    fn converts_failure_domain_required_zone_media_class_and_erasure_policy() -> Result<()> {
        let rec = PlacementPolicyRecord {
            policy_id: "default".to_owned(),
            erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_4_2),
            tier1_replicas: Some(3),
            failure_domain: Some("Zone".to_owned()),
            required_zone: Some("us-east-1a".to_owned()),
            preferred_media_class: Some("NVMe".to_owned()),
            single_node_disk_ec: false,
            updated_at_ms: 42,
        };
        let policy = placement_policy_from_record(&rec)?;
        assert_eq!(
            policy.required_labels.get("zone").map(String::as_str),
            Some("us-east-1a")
        );
        assert_eq!(
            policy
                .preferred_labels
                .get("failure_domain")
                .map(String::as_str),
            Some("zone")
        );
        assert_eq!(
            policy
                .preferred_labels
                .get("media_class")
                .map(String::as_str),
            Some("nvme")
        );
        assert_eq!(
            policy
                .preferred_labels
                .get("erasure_policy")
                .map(String::as_str),
            Some("rs_4_2")
        );
        assert_eq!(policy.target_tier, TierRole::Hot);
        assert!(!policy.strict_tier);

        // Cold HDD + LRC scheme
        let cold_rec = PlacementPolicyRecord {
            policy_id: "archive".to_owned(),
            erasure_policy: ErasurePolicy::Manual(ErasureScheme::LRC_12_2_2),
            failure_domain: Some("rack".to_owned()),
            required_zone: None,
            preferred_media_class: Some("hdd".to_owned()),
            ..PlacementPolicyRecord::default()
        };
        let cold = placement_policy_from_record(&cold_rec)?;
        assert_eq!(cold.target_tier, TierRole::Cold);
        assert!(cold.required_labels.is_empty());
        assert_eq!(
            cold.preferred_labels
                .get("failure_domain")
                .map(String::as_str),
            Some("rack")
        );
        assert_eq!(
            cold.preferred_labels
                .get("erasure_policy")
                .map(String::as_str),
            Some("lrc_12_2_2")
        );

        // Auto + SSD defaults
        let ssd_rec = PlacementPolicyRecord {
            preferred_media_class: Some("ssd".to_owned()),
            ..base_record()
        };
        let ssd = placement_policy_from_record(&ssd_rec)?;
        assert_eq!(ssd.target_tier, TierRole::Hybrid);
        assert_eq!(
            ssd.preferred_labels
                .get("erasure_policy")
                .map(String::as_str),
            Some("auto")
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_failure_domain_media_class_zone_and_manual_scheme() {
        let bad_domain = PlacementPolicyRecord {
            failure_domain: Some("planet".to_owned()),
            ..base_record()
        };
        assert!(matches!(
            placement_policy_from_record(&bad_domain),
            Err(Error::InvalidArgument(_))
        ));

        let bad_media = PlacementPolicyRecord {
            preferred_media_class: Some("tape".to_owned()),
            ..base_record()
        };
        assert!(matches!(
            placement_policy_from_record(&bad_media),
            Err(Error::InvalidArgument(_))
        ));

        let bad_zone = PlacementPolicyRecord {
            required_zone: Some("bad zone/with spaces".to_owned()),
            ..base_record()
        };
        assert!(matches!(
            placement_policy_from_record(&bad_zone),
            Err(Error::InvalidArgument(_))
        ));

        let bad_scheme = PlacementPolicyRecord {
            erasure_policy: ErasurePolicy::Manual(ErasureScheme::Rs {
                data_shards: 0,
                parity_shards: 1,
            }),
            ..base_record()
        };
        assert!(matches!(
            placement_policy_from_record(&bad_scheme),
            Err(Error::InvalidArgument(_))
        ));
    }
}
