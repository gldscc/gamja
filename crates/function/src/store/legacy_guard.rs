//! Fail-closed startup guard refusing legacy pre-#599 `_gamja.lambda.*` platform tables.
#![forbid(unsafe_code)]

use contracts::table::PlatformTableClient;
use model::Error;

use super::service_error;
use crate::{FunctionError, FunctionResult};

const LEGACY_LAMBDA_TABLES: &[&str] = &[
    "_gamja.lambda.functions",
    "_gamja.lambda.versions",
    "_gamja.lambda.aliases",
    "_gamja.lambda.event_invoke_configs",
];

const UNSUPPORTED_UPGRADE_HINT: &str =
    "in-place upgrade from pre-#599 lambda naming is unsupported; fresh install required";

/// Fail closed before provisioning `_gamja.function.*` tables if any legacy `_gamja.lambda.*`
/// platform table still exists in the cluster directory.
pub fn verify_no_legacy_lambda_tables(client: &PlatformTableClient) -> FunctionResult<()> {
    if client.directory().is_none() {
        return Ok(());
    }
    for table_name in LEGACY_LAMBDA_TABLES {
        match client.resolve_readonly(table_name) {
            Ok(Some(_))
            | Err(Error::Unauthorized)
            | Err(Error::InvalidArgument(_))
            | Err(Error::Corruption(_)) => {
                return Err(FunctionError::Service(format!(
                    "legacy table `{table_name}` detected; {UNSUPPORTED_UPGRADE_HINT}"
                )));
            }
            Ok(None) => {}
            Err(err) => return Err(service_error(err)),
        }
    }
    Ok(())
}
