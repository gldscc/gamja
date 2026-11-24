use super::*;
use model::Error;
struct Failing;
impl BlobPort for Failing {
    fn prepare(
        &self,
        _: DatasetId,
        operation: OperationId,
        _: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        Err(match operation.0 {
            1 => Error::InvalidArgument("invalid"),
            2 => Error::NotFound,
            3 => Error::Conflict("conflict".into()),
            4 => Error::Corruption("bad data".into()),
            5 => Error::ResourceExhausted("busy".into()),
            6 => Error::OutcomeUnknown("unknown".into()),
            7 => Error::Io(std::io::Error::other("/secret/internal/path")),
            8 => Error::Backend(Box::new(std::io::Error::other("private backend details"))),
            _ => Error::Unauthorized,
        })
    }
    fn read_range(
        &self,
        _: &PreparedReceipt,
        _: u64,
        _: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        output.write_all(b"data")?;
        Err(Error::Corruption("failure after partial output".into()))
    }
    fn apply_decision(&self, _: &OperationDecision) -> Result<()> {
        Err(Error::Unauthorized)
    }
}
#[test]
fn domain_errors_late_read_failures_and_bad_receipts_fail_closed() -> Result<()> {
    let server = start_blob(config(), Arc::new(Failing))?;
    let client = BlobClient::new(server.address(), TOKEN)?;
    for kind in 1..=9u128 {
        let error = client
            .prepare(DatasetId(7), OperationId(kind), &mut std::io::empty())
            .unwrap_err();
        let expected = match &error {
            Error::InvalidArgument(_) => 1,
            Error::NotFound => 2,
            Error::Conflict(_) => 3,
            Error::Corruption(_) => 4,
            Error::ResourceExhausted(_) => 5,
            Error::OutcomeUnknown(_) => 6,
            Error::Io(_) => 7,
            Error::Backend(_) => 8,
            Error::Unauthorized => 9,
        };
        assert_eq!(kind, expected);
        assert!(!error.to_string().contains("/secret"));
        assert!(!error.to_string().contains("private backend"));
    }

    let receipt = PreparedReceipt {
        dataset_id: DatasetId(7),
        operation_id: OperationId(1),
        content_hash: ChunkId::from_bytes(b"data"),
        logical_bytes: 4,
    };
    let mut bytes = Vec::new();
    assert!(matches!(
        client.read_range(&receipt, 0, 4, &mut bytes),
        Err(Error::Corruption(_))
    ));
    assert_eq!(bytes, b"data");
    server.shutdown()?;

    struct Wrong;
    impl BlobPort for Wrong {
        fn prepare(
            &self,
            dataset_id: DatasetId,
            operation_id: OperationId,
            input: &mut dyn Read,
        ) -> Result<PreparedReceipt> {
            let _ = std::io::copy(input, &mut std::io::sink())?;
            Ok(PreparedReceipt {
                dataset_id,
                operation_id,
                content_hash: ChunkId([0; 32]),
                logical_bytes: 0,
            })
        }
        fn read_range(&self, _: &PreparedReceipt, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
            Ok(())
        }
        fn apply_decision(&self, _: &OperationDecision) -> Result<()> {
            Ok(())
        }
    }
    let wrong_server = start_blob(config(), Arc::new(Wrong))?;
    let wrong_client = BlobClient::new(wrong_server.address(), TOKEN)?;
    assert!(matches!(
        wrong_client.prepare(DatasetId(7), OperationId(1), &mut std::io::empty()),
        Err(Error::Corruption(_))
    ));
    wrong_server.shutdown()?;
    Ok(())
}
