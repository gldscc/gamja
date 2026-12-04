//! Wire RPC command dispatch for `/v1/metadata` (`NamespacePort`).

use crate::wire::{self, Decoder, Encoder};
use contracts::{
    DecisionOutbox, MAX_DECISION_BATCH, MAX_OBJECT_BATCH, NamespacePort, NamespacePublication,
};
use model::{DatasetId, Error, OperationId, Result};

pub(super) fn dispatch(
    service: &(dyn NamespacePort + Send + Sync),
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let (command, d) = Decoder::request(bytes)?;
    let mut e = Encoder::response();
    match command {
        wire::CAPABILITIES | wire::SCAN_OUTBOX | wire::ACKNOWLEDGE => {
            dispatch_outbox(service, command, d, &mut e)?;
        }
        wire::LOOKUP_PUBLICATION | wire::RESERVE_PUBLICATION | wire::COMMIT_PUBLICATION => {
            dispatch_publication(service, command, d, &mut e)?;
        }
        wire::COMMIT_OBJECT
        | wire::OBJECT_METADATA
        | wire::BEGIN
        | wire::COMMIT
        | wire::ABORT
        | wire::DECISION
        | wire::SCAN
        | wire::ALLOCATE => {
            dispatch_upload_lifecycle(service, command, d, &mut e)?;
        }
        wire::HEAD | wire::DELETE | wire::LIST | wire::RENAME => {
            dispatch_namespace_objects(service, command, d, &mut e)?;
        }
        _ => {
            return Err(Error::InvalidArgument(
                "unsupported Metadata RPC command".into(),
            ));
        }
    }
    e.finish()
}

fn dispatch_outbox(
    service: &(dyn NamespacePort + Send + Sync),
    command: u8,
    mut d: Decoder<'_>,
    e: &mut Encoder,
) -> Result<()> {
    match command {
        wire::CAPABILITIES => {
            d.finish()?;
            e.u8(
                (u8::from(service.decision_outbox().is_some()) * wire::CAP_OUTBOX)
                    | (u8::from(service.publication_metadata().is_some()) * wire::CAP_PUBLICATION),
            );
            Ok(())
        }
        wire::SCAN_OUTBOX => handle_scan_outbox(service, d, e),
        wire::ACKNOWLEDGE => {
            let decision = d.decision()?;
            d.finish()?;
            wire::terminal_cursor(&decision)?;
            require_decision_outbox(service)?.acknowledge(&decision)
        }
        _ => unreachable!(),
    }
}

fn handle_scan_outbox(
    service: &(dyn NamespacePort + Send + Sync),
    mut d: Decoder<'_>,
    e: &mut Encoder,
) -> Result<()> {
    let after = decode_cursor(&mut d)?;
    let limit = d.u32()? as usize;
    d.finish()?;
    batch(limit, MAX_DECISION_BATCH)?;
    let decisions = require_decision_outbox(service)?.scan_outbox(after, limit)?;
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
        if previous.is_some_and(|prev| cursor <= prev) {
            return Err(Error::Corruption(
                "backend outbox order/cursor mismatch".into(),
            ));
        }
        previous = Some(cursor);
    }
    e.u32(model::binary::checked_u32_len(
        decisions.len(),
        "metadata decision count",
    )?);
    for decision in &decisions {
        e.decision(decision)?;
    }
    Ok(())
}

fn dispatch_publication(
    service: &(dyn NamespacePort + Send + Sync),
    command: u8,
    mut d: Decoder<'_>,
    e: &mut Encoder,
) -> Result<()> {
    match command {
        wire::LOOKUP_PUBLICATION => {
            let request = d.publication_request()?;
            d.finish()?;
            let result = require_publication_metadata(service)?.lookup_publication(&request)?;
            e.u8(u8::from(result.is_some()));
            if let Some(object) = result {
                e.publication_result(&object)?;
            }
            Ok(())
        }
        wire::RESERVE_PUBLICATION => {
            let request = d.publication_request()?;
            d.finish()?;
            let upload = require_publication_metadata(service)?.reserve_publication(&request)?;
            e.request_value(&upload)
        }
        wire::COMMIT_PUBLICATION => {
            let publication = d.publication_request()?;
            let request = d.request_value()?;
            let receipt = d.receipt()?;
            d.finish()?;
            let object = require_publication_metadata(service)?.commit_publication(
                &publication,
                &request,
                &receipt,
            )?;
            e.object(&object)
        }
        _ => unreachable!(),
    }
}

fn dispatch_upload_lifecycle(
    service: &(dyn NamespacePort + Send + Sync),
    command: u8,
    mut d: Decoder<'_>,
    e: &mut Encoder,
) -> Result<()> {
    match command {
        wire::COMMIT_OBJECT => {
            let request = d.request_value()?;
            let receipt = d.receipt()?;
            let condition = d.condition()?;
            let metadata = d.metadata()?;
            d.finish()?;
            e.object(&service.commit_object(&request, &receipt, condition, &metadata)?)
        }
        wire::OBJECT_METADATA => {
            let dataset = d.dataset()?;
            let operation = d.operation()?;
            d.finish()?;
            e.metadata(&service.object_metadata(dataset, operation)?)
        }
        wire::BEGIN => {
            let request = d.request_value()?;
            d.finish()?;
            service.begin_upload(&request)
        }
        wire::COMMIT => {
            let request = d.request_value()?;
            let receipt = d.receipt()?;
            d.finish()?;
            e.object(&service.commit_upload(&request, &receipt)?)
        }
        wire::ABORT => {
            let dataset = d.dataset()?;
            let operation = d.operation()?;
            d.finish()?;
            e.decision(&service.abort_upload(dataset, operation)?)
        }
        wire::DECISION => {
            let dataset = d.dataset()?;
            let operation = d.operation()?;
            d.finish()?;
            e.decision(&service.decision(dataset, operation)?)
        }
        wire::SCAN => handle_scan_decisions(service, d, e),
        wire::ALLOCATE => {
            let dataset = d.dataset()?;
            d.finish()?;
            e.operation(service.allocate_operation(dataset)?);
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn handle_scan_decisions(
    service: &(dyn NamespacePort + Send + Sync),
    mut d: Decoder<'_>,
    e: &mut Encoder,
) -> Result<()> {
    let after = decode_cursor(&mut d)?;
    let limit = d.u32()? as usize;
    d.finish()?;
    batch(limit, MAX_DECISION_BATCH)?;
    let decisions = service.scan_decisions(after, limit)?;
    if decisions.len() > limit {
        return Err(Error::Corruption(
            "backend decision batch exceeds requested limit".into(),
        ));
    }
    e.u32(model::binary::checked_u32_len(
        decisions.len(),
        "metadata decision count",
    )?);
    for decision in &decisions {
        e.decision(decision)?;
    }
    Ok(())
}

fn dispatch_namespace_objects(
    service: &(dyn NamespacePort + Send + Sync),
    command: u8,
    mut d: Decoder<'_>,
    e: &mut Encoder,
) -> Result<()> {
    match command {
        wire::HEAD => {
            let dataset = d.dataset()?;
            let key = d.string()?;
            d.finish()?;
            key_valid(&key)?;
            e.object(&service.head(dataset, &key)?)
        }
        wire::DELETE => {
            let dataset = d.dataset()?;
            let key = d.string()?;
            let condition = d.condition()?;
            d.finish()?;
            key_valid(&key)?;
            service.delete_object(dataset, &key, condition)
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
            e.page(&page)
        }
        wire::RENAME => {
            let dataset = d.dataset()?;
            let source = d.string()?;
            let destination = d.string()?;
            d.finish()?;
            key_valid(&source)?;
            key_valid(&destination)?;
            service.rename_object(dataset, &source, &destination)
        }
        _ => unreachable!(),
    }
}

fn require_decision_outbox(
    service: &(dyn NamespacePort + Send + Sync),
) -> Result<&dyn DecisionOutbox> {
    service.decision_outbox().ok_or(Error::InvalidArgument(
        "Metadata backend has no decision outbox".into(),
    ))
}

fn require_publication_metadata(
    service: &(dyn NamespacePort + Send + Sync),
) -> Result<&dyn NamespacePublication> {
    service.publication_metadata().ok_or(Error::InvalidArgument(
        "Metadata backend has no publication receiver ledger".into(),
    ))
}

fn decode_cursor(d: &mut Decoder<'_>) -> Result<Option<(DatasetId, OperationId)>> {
    match d.u8()? {
        0 => Ok(None),
        1 => Ok(Some((d.dataset()?, d.operation()?))),
        _ => Err(Error::InvalidArgument("invalid RPC cursor tag".into())),
    }
}

fn key_valid(key: &str) -> Result<()> {
    if key.is_empty() {
        Err(Error::InvalidArgument("empty RPC object key".into()))
    } else {
        Ok(())
    }
}

fn batch(limit: usize, maximum: usize) -> Result<()> {
    if limit == 0 || limit > maximum {
        Err(Error::InvalidArgument(
            "RPC batch must contain 1..=128 entries".into(),
        ))
    } else {
        Ok(())
    }
}
