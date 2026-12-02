//! Tier 1 Approval Journal prepare, decode, and checkpoint primitives for `b"RPL1"`
//! `StripeManifest` decisions.
//!
//! Projection slot windows (`ManifestView`) live in `pool::approval::manifests` and consume
//! these pure replication-domain primitives without introducing a crate cycle.

use super::{
    MANIFEST_MUTATION_BYTES, MANIFEST_MUTATION_MAGIC, MAX_MANIFEST_BYTES, OP_DELETE_MANIFEST,
    OP_PUT_MANIFEST, STRIPE_PREFIX,
    codec::{
        check_manifest_cas, decode_manifest, decode_manifest_mutation, encode_manifest,
        encode_manifest_mutation, stripe_key,
    },
};
use contracts::replication::{SegmentId, StripeManifest};
use model::{Error, Result};
use volume::{
    Store, Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Decision, Payload},
    },
};

/// Return `true` when `decision` carries an `RPL1` stripe manifest mutation.
pub fn matches_manifest_decision(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(MANIFEST_MUTATION_MAGIC)
}

/// Prepared `RPL1` stripe manifest approval mutation ready for lane group commit.
pub struct ManifestPreparedStage {
    payload: Vec<u8>,
    encoded: [u8; Decision::HEADER_BYTES + MANIFEST_MUTATION_BYTES],
    epoch: u64,
    _memory: MemoryLease,
}

impl ManifestPreparedStage {
    /// Borrow `(epoch, encoded_header_and_mutation, payload)` for `BatchRecord` assembly.
    pub fn batch_parts(&mut self) -> (u64, &mut [u8], &[u8]) {
        (self.epoch, &mut self.encoded, &self.payload)
    }
}

/// Validated `RPL1` stripe manifest record decoded from an approval journal payload.
pub struct DecodedManifestRecord {
    pub segment: SegmentId,
    pub manifest_epoch: u64,
    pub manifest: Option<StripeManifest>,
    pub raw: Vec<u8>,
    pub memory: MemoryLease,
}

/// Validate CAS preconditions and prepare a `b"RPL1"` put-manifest approval stage.
pub fn prepare_manifest_put(
    store: &Store,
    existing: Option<&StripeManifest>,
    manifest: &StripeManifest,
    expected_epoch: Option<u64>,
) -> Result<ManifestPreparedStage> {
    manifest.validate()?;
    check_manifest_cas(existing, manifest, expected_epoch)?;
    let payload = encode_manifest(manifest)?;
    let cost = manifest_checkpoint_cost(payload.len());
    if !cost.fits(store.limits().write_limit()) {
        return Err(Error::ResourceExhausted(
            "stripe manifest approval does not fit a checkpoint".into(),
        ));
    }
    let memory = store.reserve_memory(payload.len() + 256)?;
    let mut encoded = [0u8; Decision::HEADER_BYTES + MANIFEST_MUTATION_BYTES];
    encode_manifest_mutation(
        manifest.segment,
        manifest.manifest_epoch,
        OP_PUT_MANIFEST,
        &mut encoded[Decision::HEADER_BYTES..],
    );
    Ok(ManifestPreparedStage {
        payload,
        encoded,
        epoch: manifest.manifest_epoch,
        _memory: memory,
    })
}

/// Validate CAS preconditions and prepare a `b"RPL1"` delete-manifest approval stage.
pub fn prepare_manifest_delete(
    store: &Store,
    existing: Option<&StripeManifest>,
    segment: SegmentId,
    expected_epoch: Option<u64>,
) -> Result<ManifestPreparedStage> {
    segment.validate()?;
    let Some(existing) = existing else {
        return Err(Error::NotFound);
    };
    if let Some(expected) = expected_epoch
        && existing.manifest_epoch != expected
    {
        return Err(Error::Conflict(
            "stripe manifest epoch mismatch on delete".into(),
        ));
    }
    let tombstone_epoch = existing
        .manifest_epoch
        .checked_add(1)
        .ok_or_else(|| Error::Conflict("stripe manifest epoch exhausted".into()))?;
    let cost = manifest_checkpoint_cost(0);
    if !cost.fits(store.limits().write_limit()) {
        return Err(Error::ResourceExhausted(
            "stripe manifest delete approval does not fit a checkpoint".into(),
        ));
    }
    let memory = store.reserve_memory(256)?;
    let mut encoded = [0u8; Decision::HEADER_BYTES + MANIFEST_MUTATION_BYTES];
    encode_manifest_mutation(
        segment,
        tombstone_epoch,
        OP_DELETE_MANIFEST,
        &mut encoded[Decision::HEADER_BYTES..],
    );
    Ok(ManifestPreparedStage {
        payload: Vec::new(),
        encoded,
        epoch: tombstone_epoch,
        _memory: memory,
    })
}

/// Apply one committed `RPL1` stripe manifest approval decision inside a COW checkpoint transaction.
pub fn checkpoint_manifest<'store>(
    mut tx: Transaction<'store>,
    store: &Store,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    if !payload.belongs_to(store) {
        return Err(Error::Corruption(
            "stripe manifest checkpoint belongs to another Store".into(),
        ));
    }
    let decoded = decode_manifest_record(store, &payload, record, &decision)?;
    let cost = manifest_checkpoint_cost(decoded.raw.len());
    if !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    let key = stripe_key(decoded.segment);
    match decoded.manifest {
        Some(manifest) => {
            if let Some(existing_raw) = tx.get(&key)? {
                let existing = decode_manifest(&existing_raw)?;
                if existing.manifest_epoch > manifest.manifest_epoch {
                    return Err(Error::Corruption(
                        "stripe manifest checkpoint epoch regressed".into(),
                    ));
                }
            }
            tx.put(&key, &decoded.raw)?;
        }
        None => {
            if let Some(existing_raw) = tx.get(&key)? {
                let existing = decode_manifest(&existing_raw)?;
                if existing.manifest_epoch >= decoded.manifest_epoch {
                    return Err(Error::Corruption(
                        "stripe manifest delete checkpoint epoch regressed".into(),
                    ));
                }
                tx.delete(&key)?;
            }
        }
    }
    Ok((tx, true))
}

fn manifest_checkpoint_cost(payload_bytes: usize) -> WriteCost {
    WriteCost {
        operations: 2,
        bytes: STRIPE_PREFIX.len() + 16 + payload_bytes + 128,
    }
}

/// Decode and validate one `RPL1` stripe manifest record from an approval journal payload.
pub fn decode_manifest_record(
    store: &Store,
    payload: &Payload<'_>,
    record: &Record,
    decision: &Decision<'_>,
) -> Result<DecodedManifestRecord> {
    let (segment, manifest_epoch, op) = decode_manifest_mutation(decision.mutation)?;
    if decision.epoch != manifest_epoch {
        return Err(Error::Corruption(
            "RPL1 decision epoch disagrees with manifest epoch".into(),
        ));
    }
    if op == OP_DELETE_MANIFEST {
        if record.payload_bytes() != 0 {
            return Err(Error::Corruption(
                "RPL1 stripe manifest delete must carry empty payload".into(),
            ));
        }
        let memory = store.reserve_memory(256)?;
        return Ok(DecodedManifestRecord {
            segment,
            manifest_epoch,
            manifest: None,
            raw: Vec::new(),
            memory,
        });
    }
    let len = usize::try_from(record.payload_bytes())
        .ok()
        .filter(|&n| n > 0 && n <= MAX_MANIFEST_BYTES)
        .ok_or_else(|| Error::Corruption("RPL1 stripe manifest payload outside bound".into()))?;
    let memory = store.reserve_memory(len + 256)?;
    let mut raw = vec![0u8; len];
    payload.read(&mut raw)?;
    let manifest = decode_manifest(&raw)?;
    if manifest.segment != segment || manifest.manifest_epoch != manifest_epoch {
        return Err(Error::Corruption(
            "RPL1 stripe manifest payload disagrees with mutation header".into(),
        ));
    }
    Ok(DecodedManifestRecord {
        segment,
        manifest_epoch,
        manifest: Some(manifest),
        raw,
        memory,
    })
}
