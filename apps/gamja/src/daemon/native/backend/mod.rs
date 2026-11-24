pub(crate) mod registry;
use contracts::{ObjectPublication, ObjectService};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    io::{Read, Write},
    sync::Arc,
};
/// The ordinary object namespace and its shared root NFS export.
pub(crate) struct Routes {
    pub ordinary: Arc<dyn ObjectService>,
    pub shared: Option<(DatasetId, Arc<dyn ObjectService>)>,
}
impl Routes {
    fn route(&self, dataset: DatasetId) -> &Arc<dyn ObjectService> {
        if let Some((id, service)) = &self.shared
            && *id == dataset
        {
            return service;
        }
        &self.ordinary
    }
}
pub(crate) fn local_owner(objects: Arc<dyn ObjectService>) -> Arc<dyn ObjectService> {
    Arc::new(node::LocalObjects::new(Arc::new(node::Owner::new(objects))))
}
impl ObjectService for Routes {
    fn open_read(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Option<Result<contracts::shard::ReadReply>> {
        self.route(dataset).open_read(dataset, key)
    }
    fn verified_frames(
        &self,
        _object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        Some(self)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.route(dataset).head_object(dataset, key)
    }
    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.route(dataset)
            .put_object(dataset, key, input, condition, metadata)
    }
    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<contracts::puts::PutPreparation>> {
        self.route(dataset).clone().prepare_put(dataset, key, bytes)
    }
    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.route(dataset)
            .put_object_bytes(dataset, key, input, condition, metadata)
    }
    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: contracts::puts::VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.route(dataset)
            .put_verified_buffered(dataset, key, input, condition, metadata)
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.route(object.dataset_id)
            .get_range(object, offset, length, output)
    }
    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.route(dataset).delete_object(dataset, key, condition)
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.route(dataset)
            .list_objects(dataset, prefix, after, limit)
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.route(dataset)
            .rename_object(dataset, source, destination)
    }
}
impl ObjectPublication for Routes {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.route(request.dataset_id)
            .publication()
            .ok_or(Error::InvalidArgument(
                "backend does not support durable publication",
            ))?
            .lookup_publication(request)
    }
    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        self.route(request.dataset_id)
            .publication()
            .ok_or(Error::InvalidArgument(
                "backend does not support durable publication",
            ))?
            .put_object_once(request, input)
    }
}
pub(crate) struct Credentials(pub Arc<auth::Authority>);
#[async_trait::async_trait]
impl s3::CredentialProvider for Credentials {
    async fn request_credential(&self, access: &str) -> Result<Option<s3::RequestCredential>> {
        let mut session = self
            .0
            .signing_session(access)
            .await?
            .ok_or(Error::NotFound)?;
        let credential = &mut session.credential;
        Ok(Some(s3::RequestCredential {
            credential: s3::SigningCredential {
                secret_key: std::mem::take(&mut credential.secret_key),
                session_token: credential.session_token.take(),
                expires_at: credential.expires_at,
                principal: std::mem::take(&mut credential.principal),
            },
            policy: Box::new(move |action, resource| session.allows(action, resource)),
        }))
    }

    async fn lookup(&self, access: &str) -> Result<Option<s3::SigningCredential>> {
        Ok(self
            .0
            .lookup(access)
            .await?
            .map(|credential| s3::SigningCredential {
                secret_key: credential.secret_key,
                session_token: credential.session_token,
                expires_at: credential.expires_at,
                principal: credential.principal,
            }))
    }
    async fn authorize(
        &self,
        access: &str,
        token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        self.0.authorize(access, token, action, resource).await
    }
}

impl contracts::frames::VerifiedFrameSource for Routes {
    fn get_range_frames(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let service = self.route(object.dataset_id);
        if let Some(source) = service.verified_frames(object) {
            source.get_range_frames(object, offset, length, sink)
        } else {
            service.get_range(
                object,
                offset,
                length,
                &mut contracts::frames::CopyWriter(sink),
            )
        }
    }
}

#[cfg(test)]
mod frame_tests {
    use super::*;
    use contracts::{
        BlobPort,
        frames::{FrameCredit, FrameSink},
    };
    #[derive(Default)]
    struct Sink {
        data: Vec<u8>,
        copied: usize,
    }
    impl FrameSink for Sink {
        fn frame_bytes(&self) -> usize {
            65536
        }
        fn reserve_credit(&mut self) -> Result<FrameCredit> {
            Ok(Box::new(()))
        }
        fn push(&mut self, _: FrameCredit, bytes: contracts::frames::Bytes) -> Result<()> {
            self.data.extend_from_slice(&bytes);
            Ok(())
        }
        fn push_copy(&mut self, _: FrameCredit, bytes: &[u8]) -> Result<()> {
            self.copied += bytes.len();
            self.data.extend_from_slice(bytes);
            Ok(())
        }
    }
    #[test]
    fn one_view_routes_copy_before_output_for_ordinary_and_shared_objects() {
        let dir = tempfile::tempdir().unwrap();
        let pool = pool::Pool::create_image(
            dir.path().join("one-view.img"),
            256 * 1024 * 1024,
            volume::Limits {
                max_read_views: 1,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(pool.blob().verified_frames().is_none());
        let shared_dataset = DatasetId(7);
        let shared: Arc<dyn ObjectService> = Arc::new(
            objects::FileObjects::new(pool.filesystem(shared_dataset, true).unwrap()).unwrap(),
        );
        let routes = Routes {
            ordinary: pool.user_objects(),
            shared: Some((shared_dataset, shared)),
        };
        let data = vec![7; 80000];
        for dataset in [DatasetId(8), shared_dataset] {
            let object = routes
                .put_object(
                    dataset,
                    "object",
                    &mut &data[..],
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            assert!(routes.route(dataset).verified_frames(&object).is_none());
            let mut sink = Sink::default();
            routes
                .verified_frames(&object)
                .unwrap()
                .get_range_frames(&object, 0, object.size, &mut sink)
                .unwrap();
            assert_eq!(sink.data, data);
            assert_eq!(sink.copied, data.len());
            let mut output = Vec::new();
            routes
                .get_range(&object, 0, object.size, &mut output)
                .unwrap();
            assert_eq!(output, data);
        }
        assert_eq!(pool.blob().frame_read_stats().ranges, 0);
    }
}
