use super::{
    NativeBlob, WRITER_WAIT,
    format::{Stage, corrupt},
    keys,
};
use contracts::OperationAllocator;
use model::{DatasetId, Error, OperationId, Result};

impl OperationAllocator for NativeBlob {
    fn allocate_operation(&self, dataset: DatasetId) -> Result<OperationId> {
        let mut tx = self.store().begin_write_wait(WRITER_WAIT)?;
        let mut next = match tx.get(&keys::operation_counter())? {
            Some(value) => {
                if value.len() != 16 {
                    return Err(corrupt("invalid native operation counter"));
                }
                u128::from_be_bytes(value.as_ref().try_into().unwrap())
            }
            None => 1,
        };
        for _ in 0..128 {
            if next == 0 || next >= (1u128 << 127) {
                return Err(Error::ResourceExhausted(
                    "native operation IDs exhausted".into(),
                ));
            }
            let operation = OperationId((1u128 << 127) | next);
            next += 1;
            if let Some(stage) = tx.get(&keys::stage(dataset, operation))? {
                Stage::decode(&stage)?;
                continue;
            }
            tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
            tx.commit()?;
            return Ok(operation);
        }
        Err(Error::ResourceExhausted(
            "native operation collision budget exceeded".into(),
        ))
    }
}
