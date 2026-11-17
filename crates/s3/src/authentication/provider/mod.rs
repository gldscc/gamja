/// A validated signing identity. No Debug implementation can accidentally log its secrets.
#[derive(Clone)]
pub struct SigningCredential {
    pub secret_key: String,
    pub session_token: Option<String>,
    pub expires_at: Option<u64>,
    pub principal: String,
}

/// External-IAM bridge. Implementations offload raw record/cache misses from async executors.
#[async_trait::async_trait]
pub trait CredentialProvider: Send + Sync {
    async fn lookup(&self, access_key: &str) -> model::Result<Option<SigningCredential>>;
    async fn authorize(
        &self,
        access_key: &str,
        session_token: Option<&str>,
        action: &str,
        resource: &str,
    ) -> model::Result<bool>;
}

pub(crate) struct Signer(pub std::sync::Arc<dyn CredentialProvider>);

#[async_trait::async_trait]
impl s3s::auth::S3Auth for Signer {
    async fn get_secret_key(&self, access_key: &str) -> s3s::S3Result<s3s::auth::SecretKey> {
        let credential = lookup(self.0.as_ref(), access_key).await?;
        Ok(credential.secret_key.into())
    }
}

pub(crate) async fn lookup(
    provider: &dyn CredentialProvider,
    access_key: &str,
) -> s3s::S3Result<SigningCredential> {
    if access_key.is_empty() || access_key.len() > 128 {
        return Err(s3s::s3_error!(InvalidAccessKeyId));
    }
    let credential = provider
        .lookup(access_key)
        .await
        .map_err(super::provider_error)?
        .ok_or_else(|| s3s::s3_error!(InvalidAccessKeyId))?;
    if credential.secret_key.is_empty()
        || credential.secret_key.len() > 1024
        || credential.principal.is_empty()
        || credential.principal.len() > 256
        || credential
            .session_token
            .as_ref()
            .is_some_and(|token| token.is_empty() || token.len() > 4096)
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    if credential
        .expires_at
        .is_some_and(|expiry| expiry <= crate::object::now())
    {
        return Err(s3s::s3_error!(ExpiredToken));
    }
    if credential.session_token.is_some() && credential.expires_at.is_none() {
        return Err(s3s::s3_error!(AccessDenied));
    }
    Ok(credential)
}
