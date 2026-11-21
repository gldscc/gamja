//! Exchange an authorization between stopped owners on separate hosts.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{
    Signature, Signer, SigningKey, VerifyingKey,
    pkcs8::{DecodePrivateKey, DecodePublicKey},
};
use std::os::unix::fs::PermissionsExt;

const MAX_TRANSFER_FILE: usize = 4096;
const DOMAIN: &[u8] = b"Gamja S3 owner transfer authorization v1\0";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Authorization {
    receipt: ActivationReceipt,
    signature: String,
}

pub(crate) fn authorize(
    settings: &Settings,
    source: &pool::Pool,
    prepared: &Path,
    next_epoch: u64,
    signing_key: &Path,
) -> Result<Authorization> {
    let bytes = read_file(prepared, MAX_TRANSFER_FILE)?;
    let prepared = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid prepared object copy receipt"))?;
    let key = open_signing_key(signing_key)?;
    let receipt = ActivationReceipt {
        prepared,
        epoch: next_epoch,
    };
    let message = message(&receipt)?;
    claim(settings, source, &receipt, true)?;
    Ok(Authorization {
        receipt,
        signature: URL_SAFE_NO_PAD.encode(key.sign(&message).to_bytes()),
    })
}

pub(crate) fn activate(
    settings: &Settings,
    destination: &pool::Pool,
    authorization: &Path,
) -> Result<ActivationReceipt> {
    let path = dedicated_owner(settings)?
        .transfer_public_key_file
        .as_deref()
        .ok_or(Error::InvalidArgument(
            "destination object owner requires a transfer public key",
        ))?;
    let expected = read_authorization(authorization, path)?;
    let records = destination.protocol_records(BINDING_SCOPE)?;
    let (receipt, changes) = destination_change(settings, destination, records.as_ref())?;
    if receipt != expected {
        return Err(Error::Conflict(
            "object owner authorization belongs to another copy or epoch".into(),
        ));
    }
    if let Some(changes) = changes {
        records.apply(&changes)?;
    }
    Ok(receipt)
}

/// Verify a candidate gateway range against an authenticated, activated remote.
pub(crate) fn verify_remote(
    native: &Native,
    dataset: u64,
    shard: u32,
    authorization: &Path,
    public_key: &Path,
) -> Result<ActivationReceipt> {
    let settings = native
        .object_routing
        .as_ref()
        .ok_or(Error::InvalidArgument("object routing is not configured"))?;
    Ok(authenticated_remote(
        settings,
        native.into(),
        dataset,
        shard,
        authorization,
        public_key,
    )?
    .0)
}

pub(crate) fn probe_remote(
    settings: &Settings,
    limits: PeerLimits,
    dataset: u64,
    shard: u32,
    authorization: &Path,
    public_key: &Path,
) -> Result<(gateway::VerifiedActivation, ObjectClient)> {
    let (receipt, client, digest) =
        authenticated_remote(settings, limits, dataset, shard, authorization, public_key)?;
    Ok((
        gateway::VerifiedActivation {
            source_epoch: receipt.prepared.source.epoch,
            epoch: receipt.epoch,
            pool: receipt.prepared.source.pool,
            digest,
        },
        client,
    ))
}

fn authenticated_remote(
    settings: &Settings,
    limits: PeerLimits,
    dataset: u64,
    shard: u32,
    authorization: &Path,
    public_key: &Path,
) -> Result<(ActivationReceipt, ObjectClient, [u8; 32])> {
    let receipt = read_authorization(authorization, public_key)?;
    let route = settings
        .datasets
        .iter()
        .find(|route| route.dataset == dataset)
        .ok_or(Error::NotFound)?;
    let (index, range) = route
        .ranges
        .iter()
        .enumerate()
        .find(|(_, range)| range.shard == shard)
        .ok_or(Error::NotFound)?;
    let old = receipt.prepared.source;
    let binding = encode_bindings(vec![Binding {
        dataset,
        start: &range.start,
        end: route
            .ranges
            .get(index + 1)
            .map(|range| range.start.as_str()),
        shard: None,
        epoch: old.epoch,
    }])?;
    if range.epoch(settings.epoch) != receipt.epoch
        || old.epoch.checked_add(1) != Some(receipt.epoch)
        || old.binding_hash != ChunkId::from_bytes(&binding).0
    {
        return Err(Error::Conflict(
            "object owner authorization differs from candidate route".into(),
        ));
    }
    let client = range.connect(limits, settings.epoch)?;
    let digest = digest(&receipt)?;
    if client.activation_digest()? != Some(digest) {
        return Err(Error::Conflict(
            "remote object owner has not published the expected activation".into(),
        ));
    }
    Ok((receipt, client, digest))
}

fn read_authorization(authorization: &Path, public_key: &Path) -> Result<ActivationReceipt> {
    let public = read_file(public_key, MAX_TRANSFER_FILE)?;
    let key = std::str::from_utf8(&public)
        .ok()
        .and_then(|public| VerifyingKey::from_public_key_pem(public).ok())
        .ok_or(Error::InvalidArgument(
            "invalid Ed25519 transfer public key",
        ))?;
    let bytes = read_file(authorization, MAX_TRANSFER_FILE)?;
    let authorization: Authorization = serde_json::from_slice(&bytes)
        .map_err(|_| Error::InvalidArgument("invalid object owner authorization"))?;
    let signature = URL_SAFE_NO_PAD
        .decode(authorization.signature)
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok())
        .ok_or(Error::InvalidArgument(
            "invalid object owner authorization signature",
        ))?;
    key.verify_strict(&message(&authorization.receipt)?, &signature)
        .map_err(|_| {
            Error::Conflict(
                "object owner authorization signature does not match configured key".into(),
            )
        })?;

    Ok(authorization.receipt)
}

fn message(receipt: &ActivationReceipt) -> Result<Vec<u8>> {
    let mut message = DOMAIN.to_vec();
    serde_json::to_writer(&mut message, receipt)
        .map_err(|error| Error::Backend(Box::new(error)))?;
    Ok(message)
}

fn open_signing_key(path: &Path) -> Result<SigningKey> {
    if !fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "transfer signing key must be a regular file",
        ));
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > MAX_TRANSFER_FILE as u64
    {
        return Err(Error::InvalidArgument(
            "transfer signing key must be a private regular file",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_TRANSFER_FILE as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TRANSFER_FILE {
        return Err(Error::InvalidArgument("transfer signing key is too large"));
    }
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|pem| SigningKey::from_pkcs8_pem(pem).ok())
        .ok_or(Error::InvalidArgument(
            "invalid Ed25519 transfer signing key",
        ))
}
