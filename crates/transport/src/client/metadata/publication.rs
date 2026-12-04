use super::*;
use model::{ObjectInfo, PublicationRequest};
impl NamespacePublication for MetadataClient {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.require_publication()?;
        let mut e = Encoder::request(wire::LOOKUP_PUBLICATION);
        e.publication_request(request)?;
        self.connection.call(e, |d| match d.u8()? {
            0 => Ok(None),
            1 => {
                let object = d.publication_result()?;
                if object.dataset_id != request.dataset_id
                    || object.key != request.key
                    || object.application_metadata != request.application_metadata
                {
                    return Err(Error::Corruption(
                        "remote publication result identity mismatch".into(),
                    ));
                }
                Ok(Some(object))
            }
            _ => Err(Error::Corruption(
                "invalid remote publication optional tag".into(),
            )),
        })
    }
    fn reserve_publication(&self, request: &PublicationRequest) -> Result<UploadRequest> {
        self.require_publication()?;
        let mut e = Encoder::request(wire::RESERVE_PUBLICATION);
        e.publication_request(request)?;
        self.connection.call(e, |d| {
            let upload = d.request_value()?;
            if upload.dataset_id != request.dataset_id || upload.key != request.key {
                return Err(Error::Corruption(
                    "remote publication reservation identity mismatch".into(),
                ));
            }
            Ok(upload)
        })
    }
    fn commit_publication(
        &self,
        publication: &PublicationRequest,
        request: &UploadRequest,
        receipt: &PreparedReceipt,
    ) -> Result<CommittedObject> {
        self.require_publication()?;
        let mut e = Encoder::request(wire::COMMIT_PUBLICATION);
        e.publication_request(publication)?;
        e.request_value(request)?;
        e.receipt(receipt);
        self.connection.call(e, |d| {
            let object = d.object()?;
            if object.dataset_id != publication.dataset_id
                || object.key != publication.key
                || object.receipt != *receipt
            {
                return Err(Error::Corruption(
                    "remote publication commit identity mismatch".into(),
                ));
            }
            Ok(object)
        })
    }
}
impl MetadataClient {
    fn require_publication(&self) -> Result<()> {
        if self.capabilities & wire::CAP_PUBLICATION == 0 {
            Err(Error::InvalidArgument(
                "remote Metadata backend has no publication receiver ledger".into(),
            ))
        } else {
            Ok(())
        }
    }
}
