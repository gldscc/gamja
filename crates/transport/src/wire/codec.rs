use super::{
    MAX_MESSAGE, MAX_STRING, REQUEST_MAGIC, RESPONSE_MAGIC, RESPONSE_PREFIX_BYTES, VERSION,
};
use model::{
    ChunkId, CommittedObject, DatasetId, Error, NamespacePage, ObjectCondition, ObjectVersion,
    OperationDecision, OperationId, PreparedReceipt, Result, UploadRequest,
};

pub(crate) struct Encoder {
    bytes: Vec<u8>,
}
impl Encoder {
    pub(crate) const EMPTY_SUCCESS: [u8; RESPONSE_PREFIX_BYTES] = {
        let mut bytes = [0; RESPONSE_PREFIX_BYTES];
        let (magic, tail) = bytes.split_at_mut(RESPONSE_MAGIC.len());
        magic.copy_from_slice(RESPONSE_MAGIC);
        let (version, _) = tail.split_at_mut(size_of::<u16>());
        version.copy_from_slice(&VERSION.to_le_bytes());
        bytes
    };

    pub fn request(command: u8) -> Self {
        let mut s = Self {
            bytes: Vec::with_capacity(128),
        };
        s.bytes.extend_from_slice(REQUEST_MAGIC);
        s.u16(VERSION);
        s.u8(command);
        s
    }
    pub fn response() -> Self {
        let mut s = Self {
            bytes: Vec::with_capacity(128),
        };
        s.bytes.extend_from_slice(&Self::EMPTY_SUCCESS);
        s
    }
    pub fn error() -> Self {
        let mut s = Self::response();
        s.bytes[10] = 1;
        s
    }
    pub fn raw() -> Self {
        Self {
            bytes: Vec::with_capacity(128),
        }
    }
    pub fn u8(&mut self, n: u8) {
        self.bytes.push(n)
    }
    pub fn u16(&mut self, n: u16) {
        self.bytes.extend_from_slice(&n.to_le_bytes())
    }
    pub fn u32(&mut self, n: u32) {
        self.bytes.extend_from_slice(&n.to_le_bytes())
    }
    pub fn u64(&mut self, n: u64) {
        self.bytes.extend_from_slice(&n.to_le_bytes())
    }
    pub fn dataset(&mut self, id: DatasetId) {
        self.u64(id.0)
    }
    pub fn fixed<const N: usize>(&mut self, bytes: &[u8; N]) {
        self.bytes.extend_from_slice(bytes);
    }
    pub fn operation(&mut self, id: OperationId) {
        self.bytes.extend_from_slice(&id.0.to_le_bytes())
    }
    pub fn string(&mut self, s: &str) -> Result<()> {
        if s.len() > MAX_STRING {
            return Err(Error::InvalidArgument("RPC string exceeds limit"));
        }
        self.u32(s.len() as u32);
        self.bytes.extend_from_slice(s.as_bytes());
        Ok(())
    }
    pub fn metadata(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > super::MAX_METADATA {
            return Err(Error::InvalidArgument("RPC object metadata exceeds 16 KiB"));
        }
        self.u32(bytes.len() as u32);
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    pub fn optional_string(&mut self, s: Option<&str>) -> Result<()> {
        self.u8(u8::from(s.is_some()));
        if let Some(s) = s {
            self.string(s)?
        }
        Ok(())
    }

    pub fn request_value(&mut self, r: &UploadRequest) -> Result<()> {
        r.validate()?;
        self.dataset(r.dataset_id);
        self.operation(r.operation_id);
        self.string(&r.key)?;
        self.u64(r.expected_generation);
        Ok(())
    }
    pub fn publication_request(&mut self, request: &model::PublicationRequest) -> Result<()> {
        request.validate()?;
        self.dataset(request.dataset_id);
        self.string(&request.key)?;
        self.bytes.extend(request.request_id.0);
        self.bytes.extend(request.signature.0);
        self.condition(request.condition);
        self.metadata(&request.application_metadata)
    }
    pub fn publication_result(&mut self, object: &model::ObjectInfo) -> Result<()> {
        let bytes = model::encode_publication_result(object)?;
        self.u32(bytes.len() as u32);
        self.bytes.extend(bytes);
        Ok(())
    }
    pub fn condition(&mut self, condition: ObjectCondition) {
        match condition {
            ObjectCondition::Any => self.u8(0),
            ObjectCondition::Missing => self.u8(1),
            ObjectCondition::Version(version) => {
                self.u8(2);
                self.bytes.extend_from_slice(&version.0)
            }
        }
    }
    pub fn receipt(&mut self, r: &PreparedReceipt) {
        self.dataset(r.dataset_id);
        self.operation(r.operation_id);
        self.bytes.extend_from_slice(&r.content_hash.0);
        self.u64(r.logical_bytes)
    }
    pub fn object(&mut self, o: &CommittedObject) -> Result<()> {
        self.dataset(o.dataset_id);
        self.string(&o.key)?;
        self.u64(o.generation);
        self.receipt(&o.receipt);
        Ok(())
    }
    pub fn decision(&mut self, d: &OperationDecision) -> Result<()> {
        match d {
            OperationDecision::Pending(r) => {
                self.u8(0);
                self.request_value(r)?
            }
            OperationDecision::Committed(o) => {
                self.u8(1);
                self.object(o)?
            }
            OperationDecision::Aborted(r) => {
                self.u8(2);
                self.request_value(r)?
            }
        }
        Ok(())
    }
    pub fn page(&mut self, page: &NamespacePage) -> Result<()> {
        if page.objects.len() > contracts::MAX_OBJECT_BATCH {
            return Err(Error::Corruption(
                "backend object batch exceeds contract".into(),
            ));
        }
        self.u32(page.objects.len() as u32);
        for object in &page.objects {
            self.object(object)?
        }
        self.optional_string(page.next_cursor.as_deref())
    }
    pub fn finish(self) -> Result<Vec<u8>> {
        if self.bytes.len() > MAX_MESSAGE {
            Err(Error::ResourceExhausted("RPC message exceeds limit".into()))
        } else {
            Ok(self.bytes)
        }
    }
}

pub(crate) struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Decoder<'a> {
    pub fn request(bytes: &'a [u8]) -> Result<(u8, Self)> {
        let mut d = Self::raw(bytes)?;
        if d.take(8)? != REQUEST_MAGIC || d.u16()? != VERSION {
            return Err(Error::InvalidArgument("unsupported RPC request version"));
        }
        let command = d.u8()?;
        Ok((command, d))
    }
    pub fn response(bytes: &'a [u8]) -> Result<Self> {
        let mut d = Self::raw(bytes)?;
        if d.take(8)? != RESPONSE_MAGIC || d.u16()? != VERSION {
            return Err(Error::Corruption("unsupported RPC response version".into()));
        }
        match d.u8()? {
            0 => Ok(d),
            1 => {
                let error = d.remote_error()?;
                d.finish()?;
                Err(error)
            }
            _ => Err(Error::Corruption("invalid RPC response status".into())),
        }
    }
    pub fn raw(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_MESSAGE {
            return Err(Error::InvalidArgument("RPC message exceeds limit"));
        }
        Ok(Self { bytes, position: 0 })
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(n)
            .ok_or(Error::InvalidArgument("RPC field overflow"))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or(Error::InvalidArgument("truncated RPC field"))?;
        self.position = end;
        Ok(bytes)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn dataset(&mut self) -> Result<DatasetId> {
        Ok(DatasetId(self.u64()?))
    }
    pub fn operation(&mut self) -> Result<OperationId> {
        Ok(OperationId(u128::from_le_bytes(
            self.take(16)?.try_into().unwrap(),
        )))
    }
    pub fn string(&mut self) -> Result<String> {
        let length = self.u32()? as usize;
        if length > MAX_STRING {
            return Err(Error::InvalidArgument("RPC string exceeds limit"));
        }
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| Error::InvalidArgument("RPC string is not UTF-8"))
    }
    pub fn metadata(&mut self) -> Result<Vec<u8>> {
        let length = self.u32()? as usize;
        if length > super::MAX_METADATA {
            return Err(Error::InvalidArgument("RPC object metadata exceeds 16 KiB"));
        }
        Ok(self.take(length)?.to_vec())
    }
    pub fn optional_string(&mut self) -> Result<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.string()?)),
            _ => Err(Error::InvalidArgument("invalid optional string tag")),
        }
    }

    pub fn request_value(&mut self) -> Result<UploadRequest> {
        let request = UploadRequest {
            dataset_id: self.dataset()?,
            operation_id: self.operation()?,
            key: self.string()?,
            expected_generation: self.u64()?,
        };
        request.validate()?;
        Ok(request)
    }
    pub fn publication_request(&mut self) -> Result<model::PublicationRequest> {
        let request = model::PublicationRequest {
            dataset_id: self.dataset()?,
            key: self.string()?,
            request_id: ChunkId(self.take(32)?.try_into().unwrap()),
            signature: ChunkId(self.take(32)?.try_into().unwrap()),
            condition: self.condition()?,
            application_metadata: self.metadata()?,
        };
        request.validate()?;
        Ok(request)
    }
    pub fn publication_result(&mut self) -> Result<model::ObjectInfo> {
        let length = self.u32()? as usize;
        if length > model::MAX_PUBLICATION_RESULT_BYTES {
            return Err(Error::Corruption(
                "remote publication result exceeds limit".into(),
            ));
        }
        model::decode_publication_result(self.take(length)?)
    }
    pub fn condition(&mut self) -> Result<ObjectCondition> {
        match self.u8()? {
            0 => Ok(ObjectCondition::Any),
            1 => Ok(ObjectCondition::Missing),
            2 => Ok(ObjectCondition::Version(ObjectVersion(
                self.take(32)?.try_into().unwrap(),
            ))),
            _ => Err(Error::InvalidArgument("invalid RPC object condition")),
        }
    }
    pub fn receipt(&mut self) -> Result<PreparedReceipt> {
        Ok(PreparedReceipt {
            dataset_id: self.dataset()?,
            operation_id: self.operation()?,
            content_hash: ChunkId(self.take(32)?.try_into().unwrap()),
            logical_bytes: self.u64()?,
        })
    }
    pub fn object(&mut self) -> Result<CommittedObject> {
        let object = CommittedObject {
            dataset_id: self.dataset()?,
            key: self.string()?,
            generation: self.u64()?,
            receipt: self.receipt()?,
        };
        if object.dataset_id != object.receipt.dataset_id || object.generation == 0 {
            return Err(Error::Corruption("invalid remote object identity".into()));
        }
        Ok(object)
    }
    pub fn decision(&mut self) -> Result<OperationDecision> {
        match self.u8()? {
            0 => Ok(OperationDecision::Pending(self.request_value()?)),
            1 => Ok(OperationDecision::Committed(self.object()?)),
            2 => Ok(OperationDecision::Aborted(self.request_value()?)),
            _ => Err(Error::InvalidArgument("invalid decision tag")),
        }
    }
    pub fn page(&mut self) -> Result<NamespacePage> {
        let count = self.u32()? as usize;
        if count > contracts::MAX_OBJECT_BATCH {
            return Err(Error::Corruption(
                "remote object batch exceeds limit".into(),
            ));
        }
        let mut objects = Vec::with_capacity(count);
        for _ in 0..count {
            objects.push(self.object()?)
        }
        Ok(NamespacePage {
            objects,
            next_cursor: self.optional_string()?,
        })
    }
    pub fn finish(self) -> Result<()> {
        if self.position != self.bytes.len() {
            Err(Error::InvalidArgument("trailing RPC bytes"))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_success_keeps_the_wire_status_prefix() -> Result<()> {
        assert_eq!(&Encoder::EMPTY_SUCCESS, b"GAMJAS01\x01\x00\x00");
        Decoder::response(&Encoder::EMPTY_SUCCESS)?.finish()
    }
}
