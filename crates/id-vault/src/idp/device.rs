//! RFC 8628 Device Authorization Grant helpers backed by `_gamja.idp.tokens`.

use crate::{
    idp::{directory::DirectoryService, types::DeviceAuthReply},
    tables::{VaultStore, set_ttl},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::{Error, Result, time::now_secs};
use serde::{Deserialize, Serialize};

const PK_DEVICE_PREFIX: &str = "OIDC#DEVICE#";
const SK_META: &str = "META";

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredDeviceCode {
    pub tenant: String,
    pub client_id: String,
    pub user_code: String,
    pub scope: String,
    pub authorized_user_id: Option<String>,
    pub denied: bool,
    pub expires_at_sec: u64,
}

pub(crate) fn start_device_authorization(
    store: &VaultStore,
    dir: &DirectoryService,
    issuer: &str,
    tenant: &str,
    client_id: &str,
    scope: &str,
) -> Result<DeviceAuthReply> {
    let _ = dir
        .get_client(tenant, client_id)?
        .filter(|c| c.enabled)
        .ok_or(Error::Unauthorized)?;
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    let device_code = URL_SAFE_NO_PAD.encode(&raw[..20]);
    let user_code_num = u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]) % 100_000_000;
    let user_code = format!(
        "{:04}-{:04}",
        user_code_num / 10_000,
        user_code_num % 10_000
    );
    let exp = now_secs().saturating_add(600);
    let rec = StoredDeviceCode {
        tenant: tenant.to_owned(),
        client_id: client_id.to_owned(),
        user_code: user_code.clone(),
        scope: scope.to_owned(),
        authorized_user_id: None,
        denied: false,
        expires_at_sec: exp,
    };
    let pk = format!("{PK_DEVICE_PREFIX}{device_code}");
    store.put_json(store.ids.idp_tokens, &pk, SK_META, &rec, |item| {
        set_ttl(item, Some(exp));
    })?;
    Ok(DeviceAuthReply {
        device_code,
        user_code: user_code.clone(),
        verification_uri: format!("{issuer}/device"),
        verification_uri_complete: format!("{issuer}/device?user_code={user_code}"),
        expires_in: 600,
        interval: 5,
    })
}

pub(crate) fn approve_device_code(
    store: &VaultStore,
    device_code: &str,
    user_id: &str,
    approve: bool,
) -> Result<()> {
    let pk = format!("{PK_DEVICE_PREFIX}{device_code}");
    let mut rec: StoredDeviceCode = store
        .get_json(store.ids.idp_tokens, &pk, SK_META)?
        .ok_or(Error::NotFound)?;
    if rec.expires_at_sec <= now_secs() {
        return Err(Error::Unauthorized);
    }
    if approve {
        rec.authorized_user_id = Some(user_id.to_owned());
    } else {
        rec.denied = true;
    }
    let exp = Some(rec.expires_at_sec);
    store.put_json(store.ids.idp_tokens, &pk, SK_META, &rec, |item| {
        set_ttl(item, exp);
    })
}

pub(crate) fn consume_device_code(
    store: &VaultStore,
    device_code: &str,
    client_id: &str,
) -> Result<(String, String, String)> {
    let pk = format!("{PK_DEVICE_PREFIX}{device_code}");
    let rec: StoredDeviceCode = store
        .get_json(store.ids.idp_tokens, &pk, SK_META)?
        .ok_or(Error::Unauthorized)?;
    if rec.expires_at_sec <= now_secs() || rec.client_id != client_id || rec.denied {
        return Err(Error::Unauthorized);
    }
    let Some(user_id) = rec.authorized_user_id else {
        return Err(Error::Conflict("authorization_pending".into()));
    };
    store.delete_item(store.ids.idp_tokens, &pk, SK_META)?;
    Ok((rec.tenant, user_id, rec.scope))
}
