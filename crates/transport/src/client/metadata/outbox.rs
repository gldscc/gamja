use super::*;
impl DecisionOutbox for MetadataClient {
    fn scan_outbox(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<Vec<OperationDecision>> {
        if self.capabilities & wire::CAP_OUTBOX == 0 {
            return Err(Error::InvalidArgument(
                "remote Metadata backend has no decision outbox".into(),
            ));
        }
        if limit == 0 || limit > MAX_DECISION_BATCH {
            return Err(Error::InvalidArgument(
                "RPC outbox batch must contain1..=128 entries".into(),
            ));
        }
        let mut e = Encoder::request(wire::SCAN_OUTBOX);
        e.u8(u8::from(after.is_some()));
        if let Some((dataset, operation)) = after {
            e.dataset(dataset);
            e.operation(operation);
        }
        e.u32(limit as u32);
        self.connection.call(e, |d| {
            let count = d.u32()? as usize;
            if count > limit {
                return Err(Error::Corruption(
                    "remote outbox batch exceeds requested limit".into(),
                ));
            }
            let mut result = Vec::with_capacity(count);
            let mut previous = after;
            for _ in 0..count {
                let decision = d.decision()?;
                let cursor = wire::terminal_cursor(&decision).map_err(|_| {
                    Error::Corruption("remote outbox contains invalid terminal decision".into())
                })?;
                if previous.is_some_and(|previous| cursor <= previous) {
                    return Err(Error::Corruption(
                        "remote outbox order/cursor mismatch".into(),
                    ));
                }
                previous = Some(cursor);
                result.push(decision);
            }
            Ok(result)
        })
    }
    fn acknowledge(&self, decision: &OperationDecision) -> Result<()> {
        if self.capabilities & wire::CAP_OUTBOX == 0 {
            return Err(Error::InvalidArgument(
                "remote Metadata backend has no decision outbox".into(),
            ));
        }
        wire::terminal_cursor(decision)?;
        let mut e = Encoder::request(wire::ACKNOWLEDGE);
        e.decision(decision)?;
        self.connection.call(e, |_| Ok(()))
    }
}
