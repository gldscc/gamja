use crate::Gateway;
use contracts::containers::{Create, Kind};
use s3s::{S3Request, S3Response, S3Result, dto::*};
pub(crate) async fn create(
    g: &Gateway,
    r: S3Request<CreateBucketInput>,
) -> S3Result<S3Response<CreateBucketOutput>> {
    if r.input.create_bucket_configuration.is_some() {
        return Err(s3s::s3_error!(InvalidLocationConstraint));
    }
    let dir = g
        .state
        .config
        .security
        .bucket_directory
        .clone()
        .ok_or_else(|| s3s::s3_error!(NotImplemented))?;
    let name = r.input.bucket;
    g.blocking(move || {
        dir.create(Create {
            kind: Kind::Bucket,
            name,
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
        })
        .map_err(crate::object::storage_error)?;
        Ok(())
    })
    .await?;
    Ok(S3Response::new(CreateBucketOutput::default()))
}
pub(crate) async fn delete(
    g: &Gateway,
    r: S3Request<DeleteBucketInput>,
) -> S3Result<S3Response<DeleteBucketOutput>> {
    let dir = g
        .state
        .config
        .security
        .bucket_directory
        .clone()
        .ok_or_else(|| s3s::s3_error!(NotImplemented))?;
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
        Ok(())
    })
    .await?;
    Ok(S3Response::new(DeleteBucketOutput::default()))
}
