/// A validated signing identity. No Debug implementation can accidentally log its secrets.
#[derive(Clone)]
pub struct SigningCredential {
    pub secret_key: contracts::SecretString,
    pub session_token: Option<String>,
    pub expires_at: Option<u64>,
    pub principal: String,
}

pub type RequestPolicy = Box<dyn Fn(&str, &str) -> model::Result<bool> + Send + Sync>;

pub struct RequestCredential {
    pub credential: SigningCredential,
    pub policy: RequestPolicy,
}

tokio::task_local! {
    pub(crate) static PUT_SIGNING: std::cell::RefCell<Option<(String, RequestCredential)>>;
}

pub(crate) fn take_request_credential(access: &str) -> Option<RequestCredential> {
    PUT_SIGNING
        .try_with(|session| {
            session
                .borrow_mut()
                .take()
                .and_then(|(key, session)| (key == access).then_some(session))
        })
        .ok()
        .flatten()
}

/// External-IAM bridge. Implementations offload raw record/cache misses from async executors.
#[async_trait::async_trait]
pub trait CredentialProvider: Send + Sync {
    async fn request_credential(
        &self,
        _access_key: &str,
    ) -> model::Result<Option<RequestCredential>> {
        Ok(None)
    }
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
        if PUT_SIGNING.try_with(|_| ()).is_ok()
            && valid_key(access_key)
            && let Some(mut session) = self
                .0
                .request_credential(access_key)
                .await
                .map_err(super::provider_error)?
        {
            validate(&session.credential)?;
            let secret = std::mem::take(&mut session.credential.secret_key);
            PUT_SIGNING.with(|slot| *slot.borrow_mut() = Some((access_key.to_owned(), session)));
            return Ok(secret.expose_secret().to_owned().into());
        }
        let credential = lookup(self.0.as_ref(), access_key).await?;
        Ok(credential.secret_key.expose_secret().to_owned().into())
    }
}

pub(crate) async fn lookup(
    provider: &dyn CredentialProvider,
    access_key: &str,
) -> s3s::S3Result<SigningCredential> {
    if !valid_key(access_key) {
        return Err(s3s::s3_error!(InvalidAccessKeyId));
    }
    let credential = provider
        .lookup(access_key)
        .await
        .map_err(super::provider_error)?
        .ok_or_else(|| s3s::s3_error!(InvalidAccessKeyId))?;
    validate(&credential)?;
    Ok(credential)
}

fn valid_key(access_key: &str) -> bool {
    !access_key.is_empty() && access_key.len() <= 128
}

fn validate(credential: &SigningCredential) -> s3s::S3Result<()> {
    if credential.secret_key.expose_secret().is_empty()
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
    Ok(())
}
