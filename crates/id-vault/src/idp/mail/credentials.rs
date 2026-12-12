use super::{EmailSettings, Error, PutEmailSettingsReq, Result, STANDARD, seal_aead};
use base64::Engine;
use transport::http_client::parse_http_url;

impl PutEmailSettingsReq {
    pub(super) fn sealed_credentials(
        &self,
        tenant: &str,
        dek: &[u8; 32],
        existing: Option<&EmailSettings>,
    ) -> Result<(Option<String>, Option<String>)> {
        let same_transport = existing.filter(|old| old.tenant == tenant && old.mode == self.mode);
        let password = update_credential(
            self.smtp_password.as_deref(),
            existing.and_then(|old| old.smtp_password_sealed_b64.as_deref()),
            same_transport.is_some_and(|old| {
                old.smtp_port == self.smtp_port
                    && old.smtp_username == self.smtp_username
                    && old
                        .smtp_host
                        .as_deref()
                        .zip(self.smtp_host.as_deref())
                        .is_some_and(|(a, b)| a.trim().eq_ignore_ascii_case(b.trim()))
            }),
            dek,
            &format!("mail-smtp-pw\0{tenant}"),
        )?;
        let token = update_credential(
            self.webhook_token.as_deref(),
            existing.and_then(|old| old.webhook_token_sealed_b64.as_deref()),
            same_transport.is_some_and(|old| {
                old.webhook_url
                    .as_deref()
                    .zip(self.webhook_url.as_deref())
                    .is_some_and(|(a, b)| same_webhook(a, b))
            }),
            dek,
            &format!("mail-webhook-tok\0{tenant}"),
        )?;
        Ok((password, token))
    }
}

// Use the sender's parser so path and query bytes retain their wire semantics.
fn same_webhook(a: &str, b: &str) -> bool {
    let (Ok(a), Ok(b)) = (parse_http_url(a), parse_http_url(b)) else {
        return false;
    };
    a.is_https == b.is_https
        && a.host.eq_ignore_ascii_case(&b.host)
        && a.port == b.port
        && a.path_and_query == b.path_and_query
}

fn update_credential(
    supplied: Option<&str>,
    previous: Option<&str>,
    same_destination: bool,
    dek: &[u8; 32],
    aad: &str,
) -> Result<Option<String>> {
    match supplied {
        Some("") => Ok(None),
        Some(secret) => Ok(Some(STANDARD.encode(seal_aead(
            dek,
            aad.as_bytes(),
            secret.as_bytes(),
            1,
        )?))),
        None if previous.is_some() && !same_destination => Err(Error::InvalidArgument(
            "mail destination changed: replace or explicitly clear the stored credential".into(),
        )),
        None => Ok(previous.map(str::to_owned)),
    }
}
