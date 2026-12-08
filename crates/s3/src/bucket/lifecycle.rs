use crate::{Gateway, authentication::resolve_actor_authority};
use contracts::containers::{Create, Kind};
use s3s::{S3Request, S3Response, S3Result, dto::*};
pub(crate) async fn create(
    g: &Gateway,
    r: S3Request<CreateBucketInput>,
) -> S3Result<S3Response<CreateBucketOutput>> {
    if r.input.create_bucket_configuration.is_some() {
        return Err(s3s::s3_error!(InvalidLocationConstraint));
    }
    let authorizer = g.state.config.security.authorizer.clone();
    let owner_namespace = if authorizer.is_some() {
        Some(
            resolve_actor_authority(&g.state, &r)
                .await?
                .caller_namespace,
        )
    } else {
        None
    };
    let dir = std::sync::Arc::clone(&g.state.config.security.bucket_directory);
    let name = r.input.bucket;
    g.blocking(move || {
        let created = dir
            .create(Create {
                kind: Kind::Bucket,
                name: name.clone(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
            })
            .map_err(crate::object::storage_error)?;
        if let (Some(authorizer), Some(owner_namespace)) = (authorizer, owner_namespace)
            && let Err(err) = authorizer
                .store()
                .record_bucket_owner(&name, &owner_namespace)
        {
            let _ = dir.delete(Kind::Bucket, &name, created.revision);
            return Err(crate::object::storage_error(err));
        }
        Ok(())
    })
    .await?;
    Ok(S3Response::new(CreateBucketOutput::default()))
}
pub(crate) async fn delete(
    g: &Gateway,
    r: S3Request<DeleteBucketInput>,
) -> S3Result<S3Response<DeleteBucketOutput>> {
    let authorizer = g.state.config.security.authorizer.clone();
    let dir = std::sync::Arc::clone(&g.state.config.security.bucket_directory);
    let name = r.input.bucket;
    g.blocking(move || {
        let c = dir
            .containers(Kind::Bucket)
            .map_err(crate::object::storage_error)?
            .into_iter()
            .find(|c| c.name == name)
            .ok_or_else(|| s3s::s3_error!(NoSuchBucket))?;
        dir.delete(Kind::Bucket, &name, c.revision)
            .map_err(|e| match e {
                model::Error::Conflict(_) => s3s::s3_error!(BucketNotEmpty),
                e => crate::object::storage_error(e),
            })?;
        if let Some(authorizer) = authorizer {
            authorizer
                .store()
                .delete_bucket_owner(&name)
                .map_err(crate::object::storage_error)?;
        }
        Ok(())
    })
    .await?;
    Ok(S3Response::new(DeleteBucketOutput::default()))
}
