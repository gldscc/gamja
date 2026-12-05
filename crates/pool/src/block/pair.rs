//! Writer-acquisition sector pairing for `ReadySectorPairing::AtWriter`.
use super::{
    Access, NativeBlockShard, SECTOR_BYTES, Scope, Transaction, WRITE_WAIT, checked_end,
    write_sector,
};
use contracts::block::{BufferedSectorWrite, shared_approval_error};
use model::{Error, Result};

pub(super) fn write_cow_offered(
    owner: &NativeBlockShard,
    scope: Result<Scope>,
    first: BufferedSectorWrite,
    take: impl FnOnce() -> Option<BufferedSectorWrite>,
) -> (Result<()>, Option<Result<()>>) {
    let _first_guard = owner.volume_locks.read(first.access.volume);
    let started = scope.and_then(|scope| {
        owner
            .store
            .begin_write_wait(WRITE_WAIT)
            .map(|tx| (scope, tx))
    });
    let peer = take();
    let _peer_guard = peer.as_ref().and_then(|p| {
        owner
            .volume_locks
            .read_if_distinct(p.access.volume, first.access.volume)
    });
    let paired = peer.is_some();
    let decision = (|| {
        let (scope, mut tx) = started?;
        let pinned = owner.pin_cache.has_any_pins_tx(&mut tx)?;
        let preimage_gen = pinned.then(|| tx.generation().saturating_add(1));
        let cross_volume = peer
            .as_ref()
            .is_some_and(|peer| peer.access.volume != first.access.volume);
        let capacity = checked_capacity(owner, &mut tx, &scope, first.access);
        let second = peer.as_ref().map(|peer| {
            let peer_scope = if peer.access == first.access {
                if peer.offset == first.offset {
                    return Err(Error::InvalidArgument(
                        "paired Block sectors overlap".into(),
                    ));
                }
                None
            } else {
                Some(owner.access_scope(peer.access)?)
            };
            // Each volume has its own durable epoch, attachment and bound.
            let capacity = if let Some(peer_scope) = &peer_scope {
                checked_capacity(owner, &mut tx, peer_scope, peer.access)?
            } else {
                *capacity.as_ref().map_err(shared_approval_error)?
            };
            check_sector(capacity, peer)?;
            Ok(peer_scope)
        });
        let first_result = capacity.and_then(|capacity| check_sector(capacity, &first));
        if first_result.is_ok() {
            stage_sector(owner, &mut tx, &scope, &first, preimage_gen)?;
        }
        drop(first);
        let second_result = match peer.zip(second) {
            Some((peer, Ok(peer_scope))) => {
                stage_sector(
                    owner,
                    &mut tx,
                    peer_scope.as_ref().unwrap_or(&scope),
                    &peer,
                    preimage_gen,
                )?;
                Some(Ok(()))
            }
            Some((_, Err(error))) => Some(Err(error)),
            None => None,
        };
        tx.commit()?;
        if first_result.is_ok()
            && matches!(second_result, Some(Ok(())))
            && model::io::trace::joint_cow_probe_enabled()
        {
            let request = model::io::trace::current().map_or(0, |trace| trace.id());
            model::log::info(
                "block_cow_pair",
                "committed",
                &[
                    model::log::Field::u64("request", request),
                    model::log::Field::u64("cross_volume", u64::from(cross_volume)),
                ],
            );
        }
        Ok((first_result, second_result))
    })();
    match decision {
        Ok(result) => result,
        Err(error) => {
            let second = paired.then(|| Err(shared_approval_error(&error)));
            (Err(error), second)
        }
    }
}

fn check_sector(capacity: u64, write: &BufferedSectorWrite) -> Result<()> {
    if write.body.len() != SECTOR_BYTES {
        return Err(Error::InvalidArgument(
            "paired Block write must be one sector".into(),
        ));
    }
    checked_end(capacity, write.offset, SECTOR_BYTES).map(|_| ())
}

fn stage_sector(
    owner: &NativeBlockShard,
    tx: &mut Transaction<'_>,
    scope: &Scope,
    write: &BufferedSectorWrite,
    preimage_gen: Option<u64>,
) -> Result<()> {
    owner.record_access(write.access, write.offset, SECTOR_BYTES);
    let key = scope.sector(write.offset / SECTOR_BYTES as u64);
    if let Some(write_gen) = preimage_gen {
        crate::branch::record_main_preimage(tx, &key, write_gen)?;
    }
    write_sector(tx, &key, &write.body)
}

fn checked_capacity(
    owner: &NativeBlockShard,
    tx: &mut Transaction<'_>,
    scope: &Scope,
    access: Access,
) -> Result<u64> {
    let state = owner.load_state(tx.get(scope.key())?)?;
    state.check_access(access)?;
    Ok(state.bytes)
}
