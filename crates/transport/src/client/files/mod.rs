//! Remote `contracts::files::FilesPort` client over `/v1/files`, `/v1/files/read`, and `/v1/files/write`.

mod io;
mod meta;
mod stream;
#[cfg(test)]
mod tests;

use super::{ClientConfig, Connection};
use crate::wire::{Encoder, files as files_wire};
use contracts::files::{FilesError, FilesResult};
use model::{DatasetId, Result};
use serde::{Serialize, de::DeserializeOwned};

#[derive(Clone)]
pub struct FilesClient {
    pub(super) connection: Connection,
}

impl FilesClient {
    pub fn with_config(config: ClientConfig, dataset: Option<DatasetId>) -> Result<Self> {
        Self::with_tls_config(config, dataset, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        dataset: Option<DatasetId>,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::with_tls_config(config, dataset, Some(tls))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        dataset: Option<DatasetId>,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(
            Connection::peer(config, tls)?,
            dataset,
        ))
    }

    pub(crate) fn from_connection(mut connection: Connection, dataset: Option<DatasetId>) -> Self {
        connection.files_dataset = dataset.map(|d| d.0.into());
        Self { connection }
    }

    /// Return a lightweight cloned client scoped to `dataset` (`x-gamja-dataset`).
    pub fn for_dataset(&self, dataset: DatasetId) -> Self {
        let mut cloned = self.clone();
        cloned.connection.files_dataset = Some(dataset.0.into());
        cloned
    }

    pub(super) fn call_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        cmd: u8,
        req: &Req,
    ) -> FilesResult<Resp> {
        let enc = files_wire::encode_json_request(cmd, req).map_err(FilesError::from)?;
        self.connection
            .message(files_wire::PATH, enc, files_wire::decode_files_result)
            .map_err(FilesError::from)?
    }

    pub(super) fn call_u64<Resp: DeserializeOwned>(
        &self,
        cmd: u8,
        value: u64,
    ) -> FilesResult<Resp> {
        let mut enc = Encoder::request(cmd);
        enc.u64(value);
        self.connection
            .message(files_wire::PATH, enc, files_wire::decode_files_result)
            .map_err(FilesError::from)?
    }

    pub(super) fn call_empty<Resp: DeserializeOwned>(&self, cmd: u8) -> FilesResult<Resp> {
        let enc = Encoder::request(cmd);
        self.connection
            .message(files_wire::PATH, enc, files_wire::decode_files_result)
            .map_err(FilesError::from)?
    }
}
