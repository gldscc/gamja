use crate::wire::{self, Decoder, Encoder};
use contracts::{MAX_DECISION_BATCH, MAX_OBJECT_BATCH, NamespacePort};
use model::{Error, Result};

pub(super) fn dispatch(
    service: &(dyn NamespacePort + Send + Sync),
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let (command, mut d) = Decoder::request(bytes)?;
    let mut e = Encoder::response();
    match command {
        wire::CAPABILITIES => {
            d.finish()?;
            e.u8(
                (u8::from(service.decision_outbox().is_some()) * wire::CAP_OUTBOX)
                    | (u8::from(service.publication_metadata().is_some()) * wire::CAP_PUBLICATION),
            );
        }
        wire::SCAN_OUTBOX => {
            let after = match d.u8()? {
                0 => None,
                1 => Some((d.dataset()?, d.operation()?)),
                _ => return Err(Error::InvalidArgument("invalid RPC cursor tag")),
            };
            let limit = d.u32()? as usize;
            d.finish()?;
            batch(limit, MAX_DECISION_BATCH)?;
            let outbox = service.decision_outbox().ok_or(Error::InvalidArgument(
                "Metadata backend has no decision outbox",
            ))?;
            let decisions = outbox.scan_outbox(after, limit)?;
            if decisions.len() > limit {
                return Err(Error::Corruption(
                    "backend outbox exceeds requested limit".into(),
                ));
            }
            let mut previous = after;
            for decision in &decisions {
                let cursor = wire::terminal_cursor(decision).map_err(|_| {
                    Error::Corruption("backend outbox has invalid terminal decision".into())
                })?;
                if previous.is_some_and(|previous| cursor <= previous) {
                    return Err(Error::Corruption(
                        "backend outbox order/cursor mismatch".into(),
                    ));
                }
                previous = Some(cursor);
            }
            e.u32(decisions.len() as u32);
            for decision in &decisions {
                e.decision(decision)?;
            }
        }
        wire::ACKNOWLEDGE => {
            let decision = d.decision()?;
            d.finish()?;
            wire::terminal_cursor(&decision)?;
            service
                .decision_outbox()
                .ok_or(Error::InvalidArgument(
                    "Metadata backend has no decision outbox",
                ))?
                .acknowledge(&decision)?;
        }
        wire::LOOKUP_PUBLICATION => {
            let request = d.publication_request()?;
            d.finish()?;
            let result = service
                .publication_metadata()
                .ok_or(Error::InvalidArgument(
                    "Metadata backend has no publication receiver ledger",
                ))?
                .lookup_publication(&request)?;
            e.u8(u8::from(result.is_some()));
            if let Some(object) = result {
                e.publication_result(&object)?;
            }
        }
        wire::RESERVE_PUBLICATION => {
            let request = d.publication_request()?;
            d.finish()?;
            let upload = service
                .publication_metadata()
                .ok_or(Error::InvalidArgument(
                    "Metadata backend has no publication receiver ledger",
                ))?
                .reserve_publication(&request)?;
            e.request_value(&upload)?;
        }
        wire::COMMIT_PUBLICATION => {
            let publication = d.publication_request()?;
            let request = d.request_value()?;
            let receipt = d.receipt()?;
            d.finish()?;
            let object = service
                .publication_metadata()
                .ok_or(Error::InvalidArgument(
                    "Metadata backend has no publication receiver ledger",
                ))?
                .commit_publication(&publication, &request, &receipt)?;
            e.object(&object)?;
        }
        wire::COMMIT_OBJECT => {
            let request = d.request_value()?;
            let receipt = d.receipt()?;
            let condition = d.condition()?;
            let metadata = d.metadata()?;
            d.finish()?;
            e.object(&service.commit_object(&request, &receipt, condition, &metadata)?)?;
        }
        wire::OBJECT_METADATA => {
            let dataset = d.dataset()?;
            let operation = d.operation()?;
            d.finish()?;
            e.metadata(&service.object_metadata(dataset, operation)?)?;
        }
        wire::BEGIN => {
            let r = d.request_value()?;
            d.finish()?;
            service.begin_upload(&r)?;
        }
        wire::COMMIT => {
            let r = d.request_value()?;
            let receipt = d.receipt()?;
            d.finish()?;
            e.object(&service.commit_upload(&r, &receipt)?)?;
        }
        wire::ABORT => {
            let dataset = d.dataset()?;
            let operation = d.operation()?;
            d.finish()?;
            e.decision(&service.abort_upload(dataset, operation)?)?;
        }
        wire::DECISION => {
            let dataset = d.dataset()?;
            let operation = d.operation()?;
            d.finish()?;
            e.decision(&service.decision(dataset, operation)?)?;
        }
        wire::HEAD => {
            let dataset = d.dataset()?;
            let key = d.string()?;
            d.finish()?;
            key_valid(&key)?;
            e.object(&service.head(dataset, &key)?)?;
        }
        wire::SCAN => {
            let after = match d.u8()? {
                0 => None,
                1 => Some((d.dataset()?, d.operation()?)),
                _ => return Err(Error::InvalidArgument("invalid RPC cursor tag")),
            };
            let limit = d.u32()? as usize;
            d.finish()?;
            batch(limit, MAX_DECISION_BATCH)?;
            let decisions = service.scan_decisions(after, limit)?;
            if decisions.len() > limit {
                return Err(Error::Corruption(
                    "backend decision batch exceeds requested limit".into(),
                ));
            }
            e.u32(decisions.len() as u32);
            for decision in &decisions {
                e.decision(decision)?
            }
        }
        wire::ALLOCATE => {
            let dataset = d.dataset()?;
            d.finish()?;
            e.operation(service.allocate_operation(dataset)?);
        }
        wire::DELETE => {
            let dataset = d.dataset()?;
            let key = d.string()?;
            let condition = d.condition()?;
            d.finish()?;
            key_valid(&key)?;
            service.delete_object(dataset, &key, condition)?;
        }
        wire::LIST => {
            let dataset = d.dataset()?;
            let prefix = d.string()?;
            let after = d.optional_string()?;
            let limit = d.u32()? as usize;
            d.finish()?;
            batch(limit, MAX_OBJECT_BATCH)?;
            let page = service.list_objects(dataset, &prefix, after.as_deref(), limit)?;
            if page.objects.len() > limit {
                return Err(Error::Corruption(
                    "backend object batch exceeds requested limit".into(),
                ));
            }
            e.page(&page)?;
        }
        wire::RENAME => {
            let dataset = d.dataset()?;
            let source = d.string()?;
            let destination = d.string()?;
            d.finish()?;
            key_valid(&source)?;
            key_valid(&destination)?;
            service.rename_object(dataset, &source, &destination)?;
        }
        _ => return Err(Error::InvalidArgument("unsupported Metadata RPC command")),
    }
    e.finish()
}
fn key_valid(key: &str) -> Result<()> {
    if key.is_empty() {
        Err(Error::InvalidArgument("empty RPC object key"))
    } else {
        Ok(())
    }
}
fn batch(limit: usize, maximum: usize) -> Result<()> {
    if limit == 0 || limit > maximum {
        Err(Error::InvalidArgument(
            "RPC batch must contain 1..=128 entries",
        ))
    } else {
        Ok(())
    }
}
