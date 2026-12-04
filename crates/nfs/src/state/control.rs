use super::{HandoffToken, persistence};
use crate::wire::*;
use std::{collections::BTreeSet, sync::Arc, time::Duration};

pub(super) fn validate_limits(clients: usize, states: usize, lease: Duration) -> Result<()> {
    if clients == 0 || clients > 1024 || states == 0 || states > 8192 || lease.is_zero() {
        Err(NfsError(INVAL))
    } else {
        Ok(())
    }
}

pub(super) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| NfsError(SERVERFAULT))?;
    if bytes.iter().all(|b| *b == 0) {
        return Err(NfsError(RESOURCE));
    }
    Ok(bytes)
}

pub(super) struct Control {
    pub(super) export: [u8; 16],
    pub(super) secret: [u8; 32],
    pub(super) epoch: u32,
    pub(super) sequence: u64,
    pub(super) owner: [u8; 16],
    pub(super) frozen: Option<[u8; 16]>,
    pub(super) identities: BTreeSet<[u8; 32]>,
}

/// Carry the filehandle signing identity and boot epoch to an offline successor.
/// Existing client and lock state belongs to a planned handoff, not a cold move.
pub fn copy_cold_identity(
    source: Arc<dyn contracts::StateStore>,
    target: Arc<dyn contracts::StateStore>,
    export: [u8; 16],
) -> Result<()> {
    let source = persistence::Persistence::native(source, export);
    let target = persistence::Persistence::native(target, export);
    let incoming = source.load_control()?;
    let existing = target.load_control()?;
    let Some(incoming) = incoming else {
        return if existing.is_none() {
            Ok(())
        } else {
            Err(NfsError(STALE_CLIENTID))
        };
    };
    let mut control = Control::decode(&incoming, export)?;
    if control.frozen.is_some() {
        return Err(NfsError(DELAY));
    }
    control.identities.clear();
    control.sequence = 0;
    let record = control.encode()?;
    match existing {
        None => target.replace_control(&record),
        Some(existing) if existing.as_ref() == record => Ok(()),
        Some(_) => Err(NfsError(STALE_CLIENTID)),
    }
}

impl Control {
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        if self.identities.len() > 2048 {
            return Err(NfsError(RESOURCE));
        }
        let mut out = Encoder::default();
        out.fixed(model::binary::Magic::NfsControlV2.as_bytes());
        out.fixed(&self.export);
        out.fixed(&self.secret);
        out.u32(self.epoch);
        out.u64(self.sequence);
        out.fixed(&self.owner);
        out.bool(self.frozen.is_some());
        out.fixed(&self.frozen.unwrap_or([0; 16]));
        let identity_count =
            u32::try_from(self.identities.len()).map_err(|_| NfsError(RESOURCE))?;
        out.u32(identity_count);
        for identity in &self.identities {
            out.fixed(identity);
        }
        let sum = blake3::hash(&out.bytes);
        out.fixed(sum.as_bytes());
        Ok(out.bytes)
    }

    pub(super) fn decode(bytes: &[u8], export: [u8; 16]) -> Result<Self> {
        if bytes.len() < 32
            || bytes.len() > 128 + 2048 * 32 + 256
            || blake3::hash(&bytes[..bytes.len() - 32]).as_bytes() != &bytes[bytes.len() - 32..]
        {
            return Err(NfsError(SERVERFAULT));
        }
        let mut input = Decoder::new(&bytes[..bytes.len() - 32]);
        let magic = input.fixed(8)?;
        if magic != model::binary::Magic::NfsControlV1.as_bytes()
            && magic != model::binary::Magic::NfsControlV2.as_bytes()
        {
            return Err(NfsError(SERVERFAULT));
        }
        if input.fixed(16)? != export {
            return Err(NfsError(SERVERFAULT));
        }
        let secret = input.array()?;
        let epoch = input.u32()?;
        let (sequence, owner, frozen) = if magic == model::binary::Magic::NfsControlV2.as_bytes() {
            let sequence = input.u64()?;
            let owner = input.array()?;
            let present = input.bool()?;
            let token = input.array()?;
            if !present && token != [0; 16] {
                return Err(NfsError(SERVERFAULT));
            }
            (sequence, owner, if present { Some(token) } else { None })
        } else {
            (0, [0; 16], None)
        };
        let count = input.u32()? as usize;
        if count > 2048 || count.checked_mul(32).is_none_or(|n| n > input.remaining()) {
            return Err(NfsError(SERVERFAULT));
        }
        let mut identities = BTreeSet::new();
        for _ in 0..count {
            if !identities.insert(input.array()?) {
                return Err(NfsError(SERVERFAULT));
            }
        }
        input.finish()?;
        Ok(Self {
            export,
            secret,
            epoch,
            sequence,
            owner,
            frozen,
            identities,
        })
    }
}

/// Check an owner-private saved transfer before deciding between warm resume and crash grace.
pub fn pending_handoff(
    store: Arc<dyn contracts::StateStore>,
    token: &HandoffToken,
) -> Result<bool> {
    let persistence = persistence::Persistence::native(store, token.export);
    let Some(control) = persistence.load_control()? else {
        return Err(NfsError(STALE_CLIENTID));
    };
    let control = Control::decode(&control, token.export)?;
    let Some(id) = control.frozen else {
        return Ok(false);
    };
    if id != token.id {
        return Err(NfsError(STALE_CLIENTID));
    }
    let bytes = persistence.load_handoff(id)?.ok_or(NfsError(SERVERFAULT))?;
    if blake3::hash(&bytes).as_bytes() != &token.digest {
        return Err(NfsError(SERVERFAULT));
    }
    Ok(true)
}

/// Recover a planned transfer token from the authoritative raw protocol records after host restart.
pub fn frozen_handoff(
    store: Arc<dyn contracts::StateStore>,
    export: [u8; 16],
) -> Result<Option<HandoffToken>> {
    let persistence = persistence::Persistence::native(store, export);
    let Some(bytes) = persistence.load_control()? else {
        return Ok(None);
    };
    let control = Control::decode(&bytes, export)?;
    let Some(id) = control.frozen else {
        return Ok(None);
    };
    let bytes = persistence.load_handoff(id)?.ok_or(NfsError(SERVERFAULT))?;
    Ok(Some(HandoffToken {
        export,
        id,
        digest: *blake3::hash(&bytes).as_bytes(),
    }))
}
