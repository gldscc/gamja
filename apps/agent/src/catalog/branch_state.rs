#![forbid(unsafe_code)]
//! `StateStore` adapter exposing `pool::BranchStore` over `__gamja_branch` (`BRANCH_STATE_NS`).

use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    block::{BlockBranchCloneReq, BlockBranchCloneResp, BlockVolumeRestoreReq, VolumeId},
    branch::{
        AsOfPoint, BRANCH_KEY_BLOCK_SNAPSHOT_CREATE_PREFIX,
        BRANCH_KEY_BLOCK_SNAPSHOT_RESTORE_PREFIX, BRANCH_KEY_BLOCK_VOLUME_GET_PREFIX,
        BRANCH_KEY_BLOCK_VOLUMES_LIST, BRANCH_KEY_CREATE_PREFIX, BRANCH_KEY_DELETE_ID_PREFIX,
        BRANCH_KEY_DELETE_PREFIX, BRANCH_KEY_DIFF_PREFIX, BRANCH_KEY_GET_PREFIX, BRANCH_KEY_LIST,
        BRANCH_KEY_LIST_PREFIX, BRANCH_KEY_MERGE_PREFIX, BRANCH_KEY_RESOLVE_AS_OF_PREFIX, BranchId,
        BranchScope, CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq,
    },
    state::RecordVisit,
};
use model::{Error, Result};
use pool::branch::BranchStore;
use std::sync::Arc;
use volume::Store;

/// [`StateStore`] adapter exposing live [`pool::branch::BranchStore`] operations over `:7000`.
pub struct BranchStateHandler {
    branches: BranchStore,
}

impl BranchStateHandler {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            branches: BranchStore::new(store),
        }
    }

    #[cfg(test)]
    pub fn with_branch_store(branches: BranchStore) -> Self {
        Self { branches }
    }

    fn encode_json<T: serde::Serialize>(val: &T) -> Result<Option<StateValue>> {
        let raw = serde_json::to_vec(val).map_err(Error::backend)?;
        Ok(Some(StateValue::from(raw)))
    }

    fn decode_json<T: serde::de::DeserializeOwned>(raw: &str, label: &str) -> Result<T> {
        serde_json::from_str(raw).map_err(|_| {
            Error::InvalidArgument(format!("invalid __gamja_branch {label} JSON").into())
        })
    }
}

impl StateStore for BranchStateHandler {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        if key == BRANCH_KEY_LIST {
            let list = self.branches.list_branches(None)?;
            return Self::encode_json(&list);
        }
        if let Some(scope_json) = key.strip_prefix(BRANCH_KEY_LIST_PREFIX) {
            let scope: BranchScope = Self::decode_json(scope_json, "scope")?;
            let list = self.branches.list_branches(Some(&scope))?;
            return Self::encode_json(&list);
        }
        if let Some(raw_id) = key.strip_prefix(BRANCH_KEY_GET_PREFIX) {
            let branch_id = BranchId::parse(raw_id)?;
            return match self.branches.get_branch(&branch_id) {
                Ok(branch) => Self::encode_json(&branch),
                Err(Error::NotFound) => Ok(None),
                Err(err) => Err(err),
            };
        }
        if let Some(as_of_json) = key.strip_prefix(BRANCH_KEY_RESOLVE_AS_OF_PREFIX) {
            let as_of: AsOfPoint = Self::decode_json(as_of_json, "as_of")?;
            let generation = self.branches.resolve_as_of(as_of)?;
            return Self::encode_json(&generation);
        }
        if let Some(req_json) = key.strip_prefix(BRANCH_KEY_CREATE_PREFIX) {
            let req: CreateBranchReq = Self::decode_json(req_json, "create")?;
            let created = self.branches.create_branch(&req)?;
            return Self::encode_json(&created);
        }
        if let Some(req_json) = key.strip_prefix(BRANCH_KEY_DIFF_PREFIX) {
            let req: DiffBranchReq = Self::decode_json(req_json, "diff")?;
            let entries = self.branches.diff_branches(&req)?;
            return Self::encode_json(&entries);
        }
        if let Some(req_json) = key.strip_prefix(BRANCH_KEY_MERGE_PREFIX) {
            let req: MergeBranchReq = Self::decode_json(req_json, "merge")?;
            let report = self.branches.merge_branch(&req)?;
            return Self::encode_json(&report);
        }
        if let Some(req_json) = key.strip_prefix(BRANCH_KEY_DELETE_PREFIX) {
            let req: DeleteBranchReq = Self::decode_json(req_json, "delete")?;
            self.branches.delete_branch(&req)?;
            return Self::encode_json(&serde_json::json!({ "deleted": true }));
        }
        if key == BRANCH_KEY_BLOCK_VOLUMES_LIST {
            let list = pool::block::list_block_volumes(self.branches.store(), None, 1024)?;
            return Self::encode_json(&list);
        }
        if let Some(raw_vol) = key.strip_prefix(BRANCH_KEY_BLOCK_VOLUME_GET_PREFIX) {
            let vol_id = VolumeId::from_hex(raw_vol)?;
            return match pool::block::get_block_volume(self.branches.store(), None, vol_id)? {
                Some(info) => Self::encode_json(&info),
                None => Ok(None),
            };
        }
        if let Some(req_json) = key.strip_prefix(BRANCH_KEY_BLOCK_SNAPSHOT_CREATE_PREFIX) {
            let req: BlockBranchCloneReq = Self::decode_json(req_json, "block_snapshot_create")?;
            req.source_volume.validate()?;
            let branch_name = req
                .branch_name
                .as_deref()
                .ok_or_else(|| Error::InvalidArgument("missing snapshot branch_name".into()))?;
            let branch_id = BranchId::parse(branch_name)?;
            let as_of = req.as_of_ms.map(AsOfPoint::TimestampMs);
            let cloned = pool::block::clone_volume_cow_branch(
                Arc::clone(self.branches.store()),
                req.shard,
                req.source_volume,
                branch_id,
                as_of,
            )?;
            let resp = BlockBranchCloneResp {
                branch_id: cloned.branch_id().as_str().to_owned(),
                base_generation: cloned.base_generation(),
                bytes: cloned.bytes(),
                branch_name: req.branch_name,
                as_of_ms: req.as_of_ms,
            };
            return Self::encode_json(&resp);
        }
        if let Some(req_json) = key.strip_prefix(BRANCH_KEY_BLOCK_SNAPSHOT_RESTORE_PREFIX) {
            let req: BlockVolumeRestoreReq = Self::decode_json(req_json, "block_snapshot_restore")?;
            let volume = VolumeId::from_hex(&req.volume_id)?;
            let branch_id = BranchId::parse(&req.branch_id)?;
            let resp = pool::block::restore_volume_cow_branch(
                Arc::clone(self.branches.store()),
                req.shard,
                volume,
                &branch_id,
            )?;
            return Self::encode_json(&resp);
        }
        Err(Error::InvalidArgument(
            "unsupported __gamja_branch load key".into(),
        ))
    }

    fn read_inline(&self, _visit: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        match key {
            "create" => {
                let req: CreateBranchReq = serde_json::from_slice(bytes).map_err(|_| {
                    Error::InvalidArgument("invalid __gamja_branch create JSON".into())
                })?;
                let _ = self.branches.create_branch(&req)?;
                Ok(())
            }
            "delete" => {
                let req: DeleteBranchReq = serde_json::from_slice(bytes).map_err(|_| {
                    Error::InvalidArgument("invalid __gamja_branch delete JSON".into())
                })?;
                self.branches.delete_branch(&req)
            }
            _ => Err(Error::InvalidArgument(
                "unsupported __gamja_branch save key".into(),
            )),
        }
    }

    fn remove(&self, key: &str) -> Result<()> {
        let Some(raw_id) = key.strip_prefix(BRANCH_KEY_DELETE_ID_PREFIX) else {
            return Err(Error::InvalidArgument(
                "unsupported __gamja_branch remove key".into(),
            ));
        };
        let branch_id = BranchId::parse(raw_id)?;
        self.branches.delete_branch(&DeleteBranchReq { branch_id })
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let mut keys: Vec<String> = self
            .branches
            .list_branches(None)?
            .into_iter()
            .map(|b| format!("{BRANCH_KEY_GET_PREFIX}{}", b.branch_id))
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .collect();
        keys.sort();
        let next_cursor = if limit > 0 && keys.len() > limit {
            keys.truncate(limit);
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage { keys, next_cursor })
    }

    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Err(Error::InvalidArgument(
            "apply is not supported on __gamja_branch".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        branch::{
            BranchDiffEntry, BranchDiffKind, BranchRef, BranchStatus, MergeReport, MergeStrategy,
        },
        security_shield::WormLockTarget,
    };
    use pool::backup::{SealWormSnapshotReq, WormLockStore};

    fn open_test_store() -> Result<(tempfile::TempDir, Arc<Store>)> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("branch-state.img");
        drop(pool::Pool::create_image(
            &img,
            16 << 20,
            volume::Limits::default(),
        )?);
        let rt =
            pool::approval::Runtime::open(std::slice::from_ref(&img), volume::Limits::default())?;
        Ok((dir, rt.pool().raw_store()))
    }

    #[test]
    fn branch_state_handler_executes_real_diff_merge_as_of_and_delete_guards() -> Result<()> {
        let (_dir, store) = open_test_store()?;
        let branch_store =
            BranchStore::with_clock(Arc::clone(&store), Arc::new(|| 1_700_000_000_000));
        branch_store.put_main(b"item/a", b"v1")?;
        let handler = BranchStateHandler::with_branch_store(branch_store.clone());

        // 1. Create branch via __gamja_branch RPC.
        let create_req = CreateBranchReq {
            branch_id: BranchId::parse("exp/real")?,
            parent_branch: None,
            scope: BranchScope::Table("orders".into()),
            as_of: None,
        };
        let created_raw = handler
            .load(&format!(
                "{BRANCH_KEY_CREATE_PREFIX}{}",
                serde_json::to_string(&create_req).unwrap()
            ))?
            .unwrap();
        let created: BranchRef = serde_json::from_slice(&created_raw).unwrap();
        assert_eq!(created.branch_id.as_str(), "exp/real");
        assert_eq!(created.status, BranchStatus::Active);

        // 2. Write a real overlay mutation on `exp/real` and verify real non-empty diff.
        let view = branch_store.open_view(&BranchId::parse("exp/real")?, None)?;
        view.put(b"item/b", b"branch-only-value")?;
        view.put(b"item/a", b"v2-modified")?;

        let diff_req = DiffBranchReq {
            source_branch: BranchId::parse("exp/real")?,
            target_branch: BranchId::main(),
            prefix_hex: None,
            limit: Some(64),
        };
        let diff_raw = handler
            .load(&format!(
                "{BRANCH_KEY_DIFF_PREFIX}{}",
                serde_json::to_string(&diff_req).unwrap()
            ))?
            .unwrap();
        let entries: Vec<BranchDiffEntry> = serde_json::from_slice(&diff_raw).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|e| e.kind == BranchDiffKind::Added));
        assert!(entries.iter().any(|e| e.kind == BranchDiffKind::Modified));

        // 3. Merge into `main` via __gamja_branch RPC and verify main store actually received keys!
        let merge_req = MergeBranchReq {
            source_branch: BranchId::parse("exp/real")?,
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
        };
        let merge_raw = handler
            .load(&format!(
                "{BRANCH_KEY_MERGE_PREFIX}{}",
                serde_json::to_string(&merge_req).unwrap()
            ))?
            .unwrap();
        let report: MergeReport = serde_json::from_slice(&merge_raw).unwrap();
        assert_eq!(report.merged_keys, 2);
        assert!(report.committed_generation.is_some());
        let snap = store.snapshot()?;
        assert_eq!(
            snap.get(b"item/b")?.as_deref(),
            Some(b"branch-only-value".as_slice())
        );
        assert_eq!(
            snap.get(b"item/a")?.as_deref(),
            Some(b"v2-modified".as_slice())
        );

        // 4. Child-branch protection and WORM lock protection on delete.
        let parent_req = CreateBranchReq {
            branch_id: BranchId::parse("exp/parent")?,
            parent_branch: None,
            scope: BranchScope::Table("orders".into()),
            as_of: None,
        };
        let child_req = CreateBranchReq {
            branch_id: BranchId::parse("exp/child")?,
            parent_branch: Some(BranchId::parse("exp/parent")?),
            scope: BranchScope::Table("orders".into()),
            as_of: None,
        };
        handler.save("create", &serde_json::to_vec(&parent_req).unwrap())?;
        handler.save("create", &serde_json::to_vec(&child_req).unwrap())?;
        assert!(matches!(
            handler.remove("delete/exp/parent"),
            Err(Error::Conflict(_))
        ));

        // Seal a WORM lock targeting `exp/child` -> delete MUST fail closed with Unauthorized!
        let worm = WormLockStore::new(Arc::clone(&store));
        worm.seal_worm_snapshot(&SealWormSnapshotReq {
            lock_id: "worm-branch-1".into(),
            target: WormLockTarget {
                scope: "table:orders".into(),
                snapshot_id: "snap-1".into(),
                branch_id: Some("exp/child".into()),
                base_generation: created.base_generation,
                principal_id: "shield".into(),
                reason: "test lock".into(),
            },
            sealed_at_ms: 1_700_000_000_000,
            retain_secs: 3600,
            sealed_by: "shield".into(),
            objects: Vec::new(),
            pinned_receipts: Vec::new(),
        })?;
        assert!(matches!(
            handler.remove("delete/exp/child"),
            Err(Error::Unauthorized)
        ));

        // 5. Resolve as_of and list work cleanly.
        let gen_raw = handler
            .load(&format!(
                "{BRANCH_KEY_RESOLVE_AS_OF_PREFIX}{}",
                serde_json::to_string(&AsOfPoint::TimestampMs(1_700_000_000_000)).unwrap()
            ))?
            .unwrap();
        let resolved_gen: u64 = serde_json::from_slice(&gen_raw).unwrap();
        assert!(resolved_gen >= 1);
        let list_raw = handler.load(BRANCH_KEY_LIST)?.unwrap();
        let listed: Vec<BranchRef> = serde_json::from_slice(&list_raw).unwrap();
        assert_eq!(listed.len(), 3);
        Ok(())
    }

    #[test]
    fn branch_state_handler_enforces_mtls_rbac_over_rpc() -> Result<()> {
        use contracts::branch::BRANCH_STATE_NS;
        use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use transport::{
            ClientConfig, MultiplexServices, ServerConfig, StateClient, StateServices,
            start_multiplex_tls,
        };

        let (_dir, store) = open_test_store()?;
        let branch_store =
            BranchStore::with_clock(Arc::clone(&store), Arc::new(|| 1_700_000_000_000));
        branch_store.put_main(b"k1", b"main-val")?;
        let handler: Arc<dyn StateStore> =
            Arc::new(BranchStateHandler::with_branch_store(branch_store.clone()));

        let (ca_mat, ca) = CaAuthority::generate("branch-mtls-test", now_secs())?;
        let ca_pem = ca_mat.cert_pem.into_bytes();
        let sign = |serial, role, node_id| -> Result<(Vec<u8>, Vec<u8>)> {
            let kp = generate_keypair_and_pop(|_| b"pop".to_vec())?;
            let cert = ca.sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id,
                dns_names: &["localhost".into()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                now_unix_secs: now_secs(),
                ttl_secs: 3600,
            })?;
            Ok((cert.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
        };
        let (ag_cert, ag_key) = sign(10, PeerRole::Agent, "agent-1")?;
        let (con_cert, con_key) = sign(11, PeerRole::Console, "console-1")?;
        let (s3_cert, s3_key) = sign(12, PeerRole::GatewayS3, "gw-s3-1")?;

        let srv = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
            MultiplexServices::default()
                .with_state(StateServices::new().with_namespace(BRANCH_STATE_NS, handler)),
            &ag_cert,
            &ag_key,
            &ca_pem,
        )?;

        let console_client = StateClient::with_tls(
            ClientConfig::mtls(srv.address()),
            BRANCH_STATE_NS,
            &ca_pem,
            &con_cert,
            &con_key,
        )?;

        // Console mTLS peer can create, diff, and merge via `__gamja_branch`.
        let create_req = CreateBranchReq {
            branch_id: BranchId::parse("exp/mtls")?,
            parent_branch: None,
            scope: BranchScope::Table("orders".into()),
            as_of: None,
        };
        let created_raw = console_client
            .load(&format!(
                "{BRANCH_KEY_CREATE_PREFIX}{}",
                serde_json::to_string(&create_req).unwrap()
            ))?
            .unwrap();
        let created: BranchRef = serde_json::from_slice(&created_raw).unwrap();
        assert_eq!(created.branch_id.as_str(), "exp/mtls");

        // Unauthorized gateway peer (GatewayS3) is denied on `__gamja_branch`.
        let s3_client = StateClient::with_tls(
            ClientConfig::mtls(srv.address()),
            BRANCH_STATE_NS,
            &ca_pem,
            &s3_cert,
            &s3_key,
        )?;
        assert!(matches!(
            s3_client.load(BRANCH_KEY_LIST),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            s3_client.load(BRANCH_KEY_BLOCK_VOLUMES_LIST),
            Err(Error::Unauthorized)
        ));

        // Real block volume listing, COW snapshot create, attached-conflict guard, and restore over mTLS.
        use contracts::{
            block::{
                Access, Attachment, BlockOwner, BlockVolumeInfo, BlockVolumeRestoreResp,
                BlockVolumeStatus, SECTOR_BYTES,
            },
            routing::{OwnerEpoch, ShardId},
        };
        let shard = pool::block::NativeBlockShard::new(Arc::clone(&store), ShardId(2));
        let vol = VolumeId([0x55; 16]);
        let epoch = OwnerEpoch(1);
        let att = Attachment {
            generation: 1,
            writer: [0x33; 16],
        };
        let access = Access {
            volume: vol,
            shard: ShardId(2),
            owner_epoch: epoch,
            attachment: att,
        };
        shard.create_volume(vol, epoch, (SECTOR_BYTES * 8) as u64)?;
        shard.attach(vol, epoch, att)?;
        shard.write(access, 0, &vec![0x42u8; SECTOR_BYTES])?;

        // Console peer lists and fetches real block volume metadata.
        let list_raw = console_client.load(BRANCH_KEY_BLOCK_VOLUMES_LIST)?.unwrap();
        let vols: Vec<BlockVolumeInfo> = serde_json::from_slice(&list_raw).unwrap();
        assert_eq!(vols.len(), 1);
        assert_eq!(vols[0].volume_id, vol.to_hex());
        assert_eq!(vols[0].status, BlockVolumeStatus::Attached);

        // Console peer creates a real COW branch snapshot via pool::block::clone_volume_cow_branch.
        let clone_req = BlockBranchCloneReq {
            source_volume: vol,
            shard: ShardId(2),
            branch_name: Some("snap-deadbeef-pre".into()),
            as_of_ms: None,
        };
        let clone_raw = console_client
            .load(&format!(
                "{BRANCH_KEY_BLOCK_SNAPSHOT_CREATE_PREFIX}{}",
                serde_json::to_string(&clone_req).unwrap()
            ))?
            .unwrap();
        let cloned: BlockBranchCloneResp = serde_json::from_slice(&clone_raw).unwrap();
        assert_eq!(cloned.branch_id, "snap-deadbeef-pre");
        assert_eq!(cloned.bytes, (SECTOR_BYTES * 8) as u64);

        // Overwrite sector 0 after snapshot, verify live attached restore fails closed with Conflict.
        shard.write(access, 0, &vec![0xEEu8; SECTOR_BYTES])?;
        let restore_req = BlockVolumeRestoreReq {
            volume_id: vol.to_hex(),
            branch_id: "snap-deadbeef-pre".into(),
            shard: Some(ShardId(2)),
        };
        let restore_key = format!(
            "{BRANCH_KEY_BLOCK_SNAPSHOT_RESTORE_PREFIX}{}",
            serde_json::to_string(&restore_req).unwrap()
        );
        assert!(matches!(
            console_client.load(&restore_key),
            Err(Error::Conflict(_))
        ));

        // Detach volume and restore via mTLS -> real sector bytes revert to 0x42!
        shard.detach(vol, epoch, att)?;
        let restore_raw = console_client.load(&restore_key)?.unwrap();
        let restored: BlockVolumeRestoreResp = serde_json::from_slice(&restore_raw).unwrap();
        assert_eq!(restored.restored_sectors, 1);
        assert_eq!(restored.deleted_sectors, 0);

        let att2 = Attachment {
            generation: 2,
            writer: [0x33; 16],
        };
        shard.attach(vol, epoch, att2)?;
        let mut buf = vec![0u8; SECTOR_BYTES];
        shard.read(
            Access {
                attachment: att2,
                ..access
            },
            0,
            &mut buf,
        )?;
        assert_eq!(buf, vec![0x42u8; SECTOR_BYTES]);

        srv.shutdown()?;
        Ok(())
    }
}
