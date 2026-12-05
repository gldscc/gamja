//! Remote `contracts::StateStore` client over `/v1/state` with `x-gamja-state-ns`.

use super::{ClientConfig, Connection};
use crate::{
    server::rbac,
    wire::{self, state as state_wire},
};
use bytes::Bytes;
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    state::{MAX_ATOMIC_STATE_BYTES, MAX_STATE_BATCH, MAX_STATE_BYTES, RecordVisit},
};
use hyper::header::HeaderValue;
use model::{Error, Result};

#[derive(Clone)]
pub struct StateClient {
    connection: Connection,
}

impl StateClient {
    pub fn with_config(config: ClientConfig, namespace: impl AsRef<str>) -> Result<Self> {
        Self::with_tls_config(config, namespace, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        namespace: impl AsRef<str>,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::with_tls_config(config, namespace, Some(tls))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        namespace: impl AsRef<str>,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        let connection = Connection::peer(config, tls)?;
        Self::from_connection(connection, namespace)
    }

    pub(crate) fn from_connection(
        mut connection: Connection,
        namespace: impl AsRef<str>,
    ) -> Result<Self> {
        let namespace = namespace.as_ref();
        rbac::validate_state_namespace(namespace)?;
        let header = HeaderValue::from_str(namespace)
            .map_err(|_| Error::InvalidArgument("invalid state namespace header".into()))?;
        connection.state_namespace = Some(header);
        Ok(Self { connection })
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        self.connection.shares_transport(&other.connection)
    }

    /// Read a batch of inline keys from a single consistent server snapshot (`CMD 55`).
    pub fn read_inline_batch(&self, keys: &[&str]) -> Result<Vec<Option<StateValue>>> {
        let body = state_wire::encode_read_inline_request(keys)?;
        let len = body.len();
        let response = self
            .connection
            .post_bytes(state_wire::PATH, &body, Some(len))?;
        if !response.is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected successful state error reply".into(),
                ))
            });
        }
        let mut raw = Vec::new();
        wire::stream::decode_bounded(
            &mut response.into_reader(),
            state_wire::MAX_READ_INLINE_STREAM_BYTES,
            |chunk| {
                raw.extend_from_slice(chunk);
                Ok(())
            },
        )?;
        let mut pos = 0;
        let count = state_wire::read_u32(&raw, &mut pos)
            .map_err(|_| Error::Corruption("truncated read_inline count".into()))?
            as usize;
        if count != keys.len() || count > MAX_STATE_BATCH {
            return Err(Error::Corruption(
                "remote read_inline count disagrees with request".into(),
            ));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            match state_wire::read_u8(&raw, &mut pos)
                .map_err(|_| Error::Corruption("truncated read_inline tag".into()))?
            {
                0 => out.push(None),
                1 => {
                    let vlen = state_wire::read_u32(&raw, &mut pos)
                        .map_err(|_| Error::Corruption("truncated read_inline length".into()))?
                        as usize;
                    if vlen > MAX_ATOMIC_STATE_BYTES {
                        return Err(Error::Corruption(
                            "remote inline state value exceeds 60 KiB".into(),
                        ));
                    }
                    let slice = state_wire::take_slice(&raw, &mut pos, vlen)
                        .map_err(|_| Error::Corruption("truncated read_inline value".into()))?;
                    out.push(Some(Bytes::copy_from_slice(slice)));
                }
                _ => {
                    return Err(Error::Corruption("invalid remote read_inline tag".into()));
                }
            }
        }
        if pos != raw.len() {
            return Err(Error::Corruption(
                "trailing bytes in read_inline reply".into(),
            ));
        }
        Ok(out)
    }
}

impl StateStore for StateClient {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        let body = state_wire::encode_load_request(key)?;
        let len = body.len();
        let response = self
            .connection
            .post_bytes(state_wire::PATH, &body, Some(len))?;
        if !response.is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected successful state load error reply".into(),
                ))
            });
        }
        let max_bytes = state_wire::MAX_LOAD_STREAM_BYTES
            .min(9u64.saturating_add(self.connection.max_stream_bytes()));
        let mut tag: Option<u8> = None;
        let mut len_buf = [0u8; 8];
        let mut len_pos = 0usize;
        let mut declared_len: Option<usize> = None;
        let mut value = Vec::new();

        wire::stream::decode_bounded(&mut response.into_reader(), max_bytes, |mut chunk| {
            if tag.is_none() {
                if chunk.is_empty() {
                    return Ok(());
                }
                tag = Some(chunk[0]);
                chunk = &chunk[1..];
                if !matches!(tag, Some(0 | 1)) {
                    return Err(Error::Corruption("invalid state load tag".into()));
                }
            }
            if tag == Some(0) {
                if !chunk.is_empty() {
                    return Err(Error::Corruption(
                        "trailing bytes after absent state".into(),
                    ));
                }
                return Ok(());
            }
            if declared_len.is_none() && !chunk.is_empty() {
                let take = (8 - len_pos).min(chunk.len());
                len_buf[len_pos..len_pos + take].copy_from_slice(&chunk[..take]);
                len_pos += take;
                chunk = &chunk[take..];
                if len_pos == 8 {
                    let vlen = u64::from_le_bytes(len_buf);
                    if vlen > MAX_STATE_BYTES as u64 || vlen > self.connection.max_stream_bytes() {
                        return Err(Error::ResourceExhausted(
                            "remote state value exceeds client bound".into(),
                        ));
                    }
                    declared_len = Some(vlen as usize);
                    value.reserve_exact(vlen as usize);
                }
            }
            if !chunk.is_empty() {
                let expected = declared_len
                    .ok_or_else(|| Error::Corruption("missing state value length".into()))?;
                if value.len() + chunk.len() > expected {
                    return Err(Error::Corruption(
                        "remote state value exceeded declared length".into(),
                    ));
                }
                value.extend_from_slice(chunk);
            }
            Ok(())
        })?;

        match tag {
            Some(0) => Ok(None),
            Some(1) => {
                let expected = declared_len
                    .ok_or_else(|| Error::Corruption("truncated state load length".into()))?;
                if value.len() != expected {
                    return Err(Error::Corruption(
                        "remote state load ended before declared length".into(),
                    ));
                }
                Ok(Some(Bytes::from(value)))
            }
            _ => Err(Error::Corruption("empty state load response".into())),
        }
    }

    fn load_batch(&self, keys: &[&str]) -> Result<Vec<Option<StateValue>>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(MAX_STATE_BATCH) {
            out.extend(self.read_inline_batch(chunk)?);
        }
        Ok(out)
    }

    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        visit(&|key| {
            let mut batch = self.read_inline_batch(&[key])?;
            Ok(batch.pop().flatten())
        })
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let prefix = state_wire::encode_save_prefix(key, bytes.len() as u64)?;
        let (response, _, _) = self
            .connection
            .upload_bytes(state_wire::PATH, prefix, bytes)?;
        self.connection.decode(response, |_| Ok(()))
    }

    fn remove(&self, key: &str) -> Result<()> {
        let body = state_wire::encode_remove_request(key)?;
        let len = body.len();
        let response = self
            .connection
            .post_bytes(state_wire::PATH, &body, Some(len))?;
        self.connection.decode(response, |_| Ok(()))
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let body = state_wire::encode_list_request(prefix, after, limit)?;
        let len = body.len();
        let response = self
            .connection
            .post_bytes(state_wire::PATH, &body, Some(len))?;
        self.connection
            .decode(response, state_wire::decode_list_response)
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let body = state_wire::encode_apply_request(changes)?;
        let len = body.len();
        let response = self
            .connection
            .post_bytes(state_wire::PATH, &body, Some(len))?;
        self.connection.decode(response, |_| Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, StateServices,
        start_multiplex,
    };
    use contracts::replication::ReplicaId;
    use parking_lot::Mutex;
    use std::{
        collections::BTreeMap,
        net::{Ipv4Addr, SocketAddr},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    const TEST_TOKEN: &str = "state-load-batch-chunk-test-token";

    #[derive(Default)]
    struct CountingBatchState {
        rows: Mutex<BTreeMap<String, Vec<u8>>>,
        load_calls: AtomicUsize,
        read_inline_sizes: Mutex<Vec<usize>>,
    }

    impl CountingBatchState {
        fn reset_counts(&self) {
            self.load_calls.store(0, Ordering::SeqCst);
            self.read_inline_sizes.lock().clear();
        }
    }

    impl StateStore for CountingBatchState {
        fn load(&self, key: &str) -> Result<Option<StateValue>> {
            self.load_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.rows.lock().get(key).cloned().map(Bytes::from))
        }

        fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
            let count = AtomicUsize::new(0);
            visit(&|key| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(self.rows.lock().get(key).cloned().map(Bytes::from))
            })?;
            self.read_inline_sizes
                .lock()
                .push(count.load(Ordering::SeqCst));
            Ok(())
        }

        fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
            self.rows.lock().insert(key.to_owned(), bytes.to_vec());
            Ok(())
        }

        fn remove(&self, key: &str) -> Result<()> {
            self.rows.lock().remove(key);
            Ok(())
        }

        fn list(&self, _prefix: &str, _after: Option<&str>, _limit: usize) -> Result<StatePage> {
            Ok(StatePage {
                keys: Vec::new(),
                next_cursor: None,
            })
        }

        fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn state_client_and_pooled_state_client_load_batch_chunks_and_handles_empty() -> Result<()> {
        let store = Arc::new(CountingBatchState::default());
        let total_keys = MAX_STATE_BATCH * 2 + 5;
        let mut keys = Vec::with_capacity(total_keys);
        let mut expected = Vec::with_capacity(total_keys);
        for i in 0..total_keys {
            let key = format!("k/{i:04}");
            if i % 11 == 0 {
                expected.push(None);
            } else {
                let value = format!("val-{i:04}").into_bytes();
                store.save(&key, &value)?;
                expected.push(Some(Bytes::from(value)));
            }
            keys.push(key);
        }
        let key_refs: Vec<&str> = keys.iter().map(String::as_str).collect();

        let server = start_multiplex(
            ServerConfig::loopback(0, TEST_TOKEN),
            MultiplexServices::default()
                .with_state(StateServices::new().with_namespace("batch-ns", store.clone())),
        )?;
        let addr = server.address();

        // 1. Direct StateClient (via concrete type and trait object).
        let client = StateClient::with_config(ClientConfig::new(addr, TEST_TOKEN), "batch-ns")?;
        assert!(client.load_batch(&[])?.is_empty());
        assert_eq!(store.load_calls.load(Ordering::SeqCst), 0);
        assert!(store.read_inline_sizes.lock().is_empty());

        let direct_dyn: Arc<dyn StateStore> = Arc::new(client);
        let got_direct = direct_dyn.load_batch(&key_refs)?;
        assert_eq!(got_direct, expected);
        assert_eq!(store.load_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            *store.read_inline_sizes.lock(),
            vec![MAX_STATE_BATCH, MAX_STATE_BATCH, 5]
        );

        // 2. PooledStateClient (via AgentPool).
        store.reset_counts();
        let pool = AgentPool::direct(
            AgentEndpoint {
                node_id: "agent-batch".into(),
                replica_id: Some(ReplicaId([1; 16])),
                address: SocketAddr::from((Ipv4Addr::LOCALHOST, addr.port())),
                is_primary: true,
                ready: true,
            },
            AgentPoolConfig::loopback(TEST_TOKEN),
        )?;
        let pooled = pool.pooled_state("batch-ns")?;
        assert!(pooled.load_batch(&[])?.is_empty());
        assert_eq!(store.load_calls.load(Ordering::SeqCst), 0);
        assert!(store.read_inline_sizes.lock().is_empty());

        let pooled_dyn: Arc<dyn StateStore> = Arc::new(pooled);
        let got_pooled = pooled_dyn.load_batch(&key_refs)?;
        assert_eq!(got_pooled, expected);
        assert_eq!(store.load_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            *store.read_inline_sizes.lock(),
            vec![MAX_STATE_BATCH, MAX_STATE_BATCH, 5]
        );

        server.shutdown()?;
        Ok(())
    }
}
