//! Remote `contracts::containers::{Directory, UploadActivity}` client over `/v1/catalog`.

use super::{ClientConfig, Connection};
use crate::wire::{Encoder, catalog as cat_wire};
use contracts::containers::{Container, Create, Directory, Kind, UploadActivity};
use model::{DatasetId, Error, Result};

#[derive(Clone)]
pub struct CatalogClient {
    connection: Connection,
}

impl CatalogClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::with_tls_config(config, Some(tls))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<crate::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self {
            connection: Connection::peer(config, tls)?,
        })
    }

    /// Resolve a container name (`Bucket` or `Share`) to its authoritative `DatasetId`.
    pub fn resolve(&self, kind: Kind, name: &str) -> Result<DatasetId> {
        let mut enc = Encoder::request(cat_wire::CMD_RESOLVE);
        cat_wire::encode_kind(&mut enc, kind);
        enc.string(name)?;
        self.connection
            .message(cat_wire::PATH, enc, cat_wire::decode_dataset)
    }

    /// Acquire a TTL-bounded server lease (`CMD 84`) with an explicit TTL in milliseconds.
    pub fn enter_with_ttl(&self, dataset: DatasetId, ttl_ms: u32) -> Result<RemoteCatalogLease> {
        let mut enc = Encoder::request(cat_wire::CMD_LEASE_ENTER);
        cat_wire::encode_dataset(&mut enc, dataset);
        enc.u32(ttl_ms);
        let (lease_id, _granted_ttl) = self
            .connection
            .message(cat_wire::PATH, enc, |d| Ok((d.u64()?, d.u32()?)))?;
        Ok(RemoteCatalogLease {
            connection: self.connection.clone(),
            lease_id,
            released: false,
        })
    }
}

/// Active remote slot lease whose `Drop` releases the server-side guard (`CMD 85`).
pub struct RemoteCatalogLease {
    connection: Connection,
    lease_id: u64,
    released: bool,
}

impl RemoteCatalogLease {
    pub fn release(mut self) -> Result<()> {
        self.released = true;
        let mut enc = Encoder::request(cat_wire::CMD_LEASE_RELEASE);
        enc.u64(self.lease_id);
        self.connection.message(cat_wire::PATH, enc, |_| Ok(()))
    }
}

impl Drop for RemoteCatalogLease {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let mut enc = Encoder::request(cat_wire::CMD_LEASE_RELEASE);
        enc.u64(self.lease_id);
        let _ = self.connection.message(cat_wire::PATH, enc, |_| Ok(()));
    }
}

impl Directory for CatalogClient {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        let mut enc = Encoder::request(cat_wire::CMD_LIST);
        cat_wire::encode_kind(&mut enc, kind);
        self.connection.message(cat_wire::PATH, enc, |d| {
            let count = d.u32()? as usize;
            if count > cat_wire::MAX_CATALOG_CONTAINERS {
                return Err(Error::Corruption(
                    "remote catalog container list exceeds limit".into(),
                ));
            }
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(cat_wire::decode_container(d)?);
            }
            Ok(out)
        })
    }

    fn create(&self, request: Create) -> Result<Container> {
        let mut enc = Encoder::request(cat_wire::CMD_CREATE);
        cat_wire::encode_create(&mut enc, &request)?;
        self.connection
            .message(cat_wire::PATH, enc, cat_wire::decode_container)
    }

    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        let mut enc = Encoder::request(cat_wire::CMD_DELETE);
        cat_wire::encode_kind(&mut enc, kind);
        enc.string(name)?;
        enc.u64(revision);
        self.connection.message(cat_wire::PATH, enc, |_| Ok(()))
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let lease = self.enter_with_ttl(dataset, cat_wire::DEFAULT_LEASE_TTL_MS)?;
        Ok(Box::new(lease))
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.resolve(Kind::Bucket, name)
    }
}

impl UploadActivity for CatalogClient {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool> {
        let mut enc = Encoder::request(cat_wire::CMD_UPLOAD_ACTIVITY);
        cat_wire::encode_dataset(&mut enc, dataset);
        self.connection
            .message(cat_wire::PATH, enc, |d| match d.u8()? {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(Error::Corruption(
                    "invalid remote upload activity boolean".into(),
                )),
            })
    }
}
