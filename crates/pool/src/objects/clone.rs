use super::*;
impl contracts::ObjectCloning for SmallObjects {
    fn domain_id(&self) -> [u8; 16] {
        self.blob.store().id()
    }
    fn max_bytes(&self) -> u64 {
        crate::blob::MAX_SMALL_BYTES as u64
    }
    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let ObjectReference::Blob(receipt) = &source.reference else {
            return Err(Error::InvalidArgument(
                "native clone requires a Blob source".into(),
            ));
        };
        if source.size > crate::blob::MAX_SMALL_BYTES as u64 || domain != self.blob.store().id() {
            return Err(Error::InvalidArgument(
                "native clone domain or size differs".into(),
            ));
        }
        for _ in 0..RETRIES {
            let mut prepared = false;
            let result = self.metadata.commit_native_clone(
                domain,
                source,
                target,
                condition,
                metadata,
                |tx| {
                    prepared = true;
                    tx.with_native(|raw| self.blob.clone_receipt_in(raw, receipt))
                },
            );
            match result {
                Ok(NativeCommit::Published(object)) => {
                    return ObjectInfo::from_blob(object, metadata.to_vec());
                }
                Ok(NativeCommit::OperationCollision(_)) => {
                    self.blob.allocate_operation(source.dataset_id)?;
                }
                Err(Error::Conflict(_)) if prepared => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "native clone retry limit reached".into(),
        ))
    }
}
