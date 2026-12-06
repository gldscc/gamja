use super::super::*;
use sha2::Digest;
struct HashWriter<'a> {
    output: &'a mut dyn Write,
    hash: sha2::Sha256,
}
impl Write for HashWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        use sha2::Digest;
        let written = self.output.write(bytes)?;
        self.hash.update(&bytes[..written]);
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn each_part(state: &State, value: &Upload, output: &mut dyn Write) -> Result<()> {
    for part in 0..value.parts {
        let (part, _) = storage::load::<Part>(state, &part_key(&value.id, part))?
            .ok_or_else(|| Error::new(500, "UNKNOWN", "upload part metadata missing"))?;
        let object = state.objects.head_object(state.config.dataset, &part.key)?;
        if object.size != part.bytes {
            return Err(Error::new(500, "UNKNOWN", "upload part size mismatch"));
        }
        state.objects.get_range(&object, 0, object.size, output)?;
    }
    Ok(())
}
pub(super) fn try_compose(
    state: &State,
    value: &Upload,
    repo: &str,
    digest: &str,
) -> Result<Option<model::ObjectInfo>> {
    let Some(capability) = state.objects.cloning() else {
        return Ok(None);
    };
    if value.parts <= 1 || value.bytes > capability.max_bytes() {
        return Ok(None);
    }
    let Some(cp) = value
        .sha256_state
        .as_ref()
        .filter(|cp| cp.total_bytes == value.bytes)
    else {
        return Ok(None);
    };
    let Some(computed) = cp.finish_digest() else {
        return Ok(None);
    };
    if computed != digest {
        return Err(Error::new(
            400,
            "DIGEST_INVALID",
            "uploaded bytes do not match digest",
        ));
    }
    let mut sources = Vec::with_capacity(value.parts as usize);
    for idx in 0..value.parts {
        let (part, _) = storage::load::<Part>(state, &part_key(&value.id, idx))?
            .ok_or_else(|| Error::new(500, "UNKNOWN", "upload part metadata missing"))?;
        let object = state.objects.head_object(state.config.dataset, &part.key)?;
        if object.size != part.bytes {
            return Err(Error::new(500, "UNKNOWN", "upload part size mismatch"));
        }
        if model::hex::decode_array_lower::<32>(&part.object_version, "").ok()
            != Some(object.version.0)
        {
            return Ok(None);
        }
        sources.push(object);
    }
    let object = capability.compose_objects(
        capability.domain_id(),
        &sources,
        &wire::blob_key(repo, digest),
        ObjectCondition::Any,
        digest.as_bytes(),
    )?;
    Ok(Some(object))
}

pub(super) fn publish(
    state: &Arc<State>,
    value: &Upload,
    repo: &str,
    digest: &str,
) -> Result<Option<model::ObjectInfo>> {
    // Hash the actual copy. A mismatch is a terminal reader error, never a clean input EOF.
    let (mut writer, receiver) = crate::blob::channel(state, value.bytes)?;
    let producer_state = state.clone();
    let producer_value = value.clone();
    let expected_digest = digest.to_owned();
    let handle = tokio::runtime::Handle::try_current()
        .map_err(|_| Error::new(500, "UNKNOWN", "registry runtime unavailable"))?;
    let producer = handle.spawn_blocking(move || {
        // Keep the sender outside the unwind scope: a panic after all bytes is not clean EOF.
        let copied = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut copy = HashWriter {
                output: &mut writer,
                hash: sha2::Sha256::new(),
            };
            let result = each_part(&producer_state, &producer_value, &mut copy);
            let mismatch = result.is_ok()
                && format!("sha256:{}", model::hex::encode(&copy.hash.finalize()))
                    != expected_digest;
            (
                result.map_err(|_| std::io::Error::other("registry part read failed")),
                mismatch,
            )
        }));
        let (result, mismatch) = copied.unwrap_or_else(|_| {
            (
                Err(std::io::Error::other("registry copy worker panicked")),
                false,
            )
        });
        let result = result.and_then(|()| {
            if mismatch {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "registry digest mismatch",
                ))
            } else {
                Ok(())
            }
        });
        writer.finish(result);
        mismatch
    });
    let mut reader = receiver.into_reader();
    let result = state.objects.put_object(
        state.config.dataset,
        &wire::blob_key(repo, digest),
        &mut reader,
        ObjectCondition::Any,
        digest.as_bytes(),
    );
    drop(reader);
    let joined = handle.block_on(producer);
    let mismatch = joined.map_err(|_| Error::new(500, "UNKNOWN", "upload copy worker failed"))?;
    if mismatch {
        match result {
            Ok(_) => {
                return Err(Error::new(
                    500,
                    "UNKNOWN",
                    "storage accepted an invalid input stream",
                ));
            }
            Err(error @ model::Error::OutcomeUnknown(_)) => return Err(error.into()),
            Err(_) => {}
        }
        return Ok(None);
    }
    Ok(Some(result?))
}
