//! Authentication & authorization modules for `gamja-gw-rdb`:
//! - RFC 5802 / RFC 7677 `SCRAM-SHA-256` (`scram`)
//! - AWS RDS IAM Database Auth `rds-db:connect` (`rds_iam`)
//! - AWS RDS Data API `rds-data` SigV4 (`rds_data_sigv4`)

pub mod rds_data_sigv4;
pub mod rds_iam;
pub mod scram;

pub use rds_data_sigv4::{RdsDataIdentity, RdsDataVerifier};
pub use rds_iam::{RdsIamVerifier, parse_rds_auth_token};
pub use scram::{ScramServerFirst, ScramVerifier};
