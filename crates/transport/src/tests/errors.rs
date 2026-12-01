use super::*;
use model::Error;

struct Failing(bool);
impl BlobPort for Failing {
    fn prepare(
        &self,
        ds: DatasetId,
        op: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedReceipt> {
        if self.0 {
            let _ = std::io::copy(input, &mut std::io::sink())?;
            return Ok(PreparedReceipt {
                dataset_id: ds,
                operation_id: op,
                content_hash: ChunkId([0; 32]),
                logical_bytes: 0,
            });
        }
        Err(match op.0 {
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
    fn read_range(&self, _: &PreparedReceipt, _: u64, _: u64, out: &mut dyn Write) -> Result<()> {
        out.write_all(b"data")?;
        Err(Error::Corruption("failure after partial output".into()))
    }
    fn apply_decision(&self, _: &OperationDecision) -> Result<()> {
        Err(Error::Unauthorized)
    }
}

#[test]
fn domain_errors_late_read_failures_and_bad_receipts_fail_closed() -> Result<()> {
    let srv = start_blob(config(), Arc::new(Failing(false)))?;
    let cli = BlobClient::new(srv.address(), TOKEN)?;
    for kind in 1..=9u128 {
        let err = cli
            .prepare(DatasetId(7), OperationId(kind), &mut std::io::empty())
            .unwrap_err();
        let got = match &err {
            Error::InvalidArgument(_) | Error::InvalidInput(_) => 1,
            Error::NotFound => 2,
            Error::Conflict(_) => 3,
            Error::Corruption(_) => 4,
            Error::ResourceExhausted(_) => 5,
            Error::OutcomeUnknown(_) => 6,
            Error::Io(_) => 7,
            Error::Backend(_) => 8,
            Error::Unauthorized => 9,
        };
        assert_eq!(kind, got);
        assert!(
            !err.to_string().contains("/secret") && !err.to_string().contains("private backend")
        );
    }
    let r = PreparedReceipt {
        dataset_id: DatasetId(7),
        operation_id: OperationId(1),
        content_hash: ChunkId::from_bytes(b"data"),
        logical_bytes: 4,
    };
    let mut bytes = Vec::new();
    assert!(matches!(
        cli.read_range(&r, 0, 4, &mut bytes),
        Err(Error::Corruption(_))
    ));
    assert_eq!(bytes, b"data");
    srv.shutdown()?;

    let wrong = start_blob(config(), Arc::new(Failing(true)))?;
    assert!(matches!(
        BlobClient::new(wrong.address(), TOKEN)?.prepare(
            DatasetId(7),
            OperationId(1),
            &mut std::io::empty()
        ),
        Err(Error::Corruption(_))
    ));
    wrong.shutdown()
}
