use super::*;
use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};

async fn replay_fixture() -> Result<crate::tests::TestVaultHandle> {
    open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x11; 32]))).await
}

fn seed_consumed(idp: &OidcIdp, used_in_payload: bool, expires_at_sec: u64) -> Result<()> {
    let rec = StoredRefreshToken {
        tenant: "acme".into(),
        family_id: "family".into(),
        client_id: "client".into(),
        user_id: "alice".into(),
        scope: "openid".into(),
        session_tags: BTreeMap::new(),
        auth_time: None,
        used: used_in_payload,
        expires_at_sec,
    };
    idp.store.put_json(
        idp.store.ids.idp_tokens,
        &format!("{PK_REFRESH_PREFIX}token"),
        SK_META,
        &rec,
        |item| {
            // A stale unused payload reaches the CAS, where the consumed flag forces conflict.
            item.insert("used".into(), AttributeValue::Bool(true));
            item.insert(
                "gsi_family_id_pk".into(),
                AttributeValue::S(rec.family_id.clone()),
            );
        },
    )
}

fn family_revoked(idp: &OidcIdp) -> Result<bool> {
    Ok(idp
        .store
        .get_item(
            idp.store.ids.idp_tokens,
            &format!("{PK_FAMILY_REVOKED_PREFIX}family"),
            SK_META,
        )?
        .is_some())
}

#[tokio::test]
async fn consumed_and_conflicting_refreshes_revoke_and_audit_once() -> Result<()> {
    for used_in_payload in [true, false] {
        let h = replay_fixture().await?;
        let idp = &h.svc.idp;
        seed_consumed(idp, used_in_payload, now_secs() + 3600)?;
        assert!(matches!(
            idp.refresh_token("token", "client"),
            Err(Error::Unauthorized)
        ));
        assert!(family_revoked(idp)?);
        assert!(
            idp.store
                .get_item(
                    idp.store.ids.idp_tokens,
                    &format!("{PK_REFRESH_PREFIX}token"),
                    SK_META
                )?
                .is_none()
        );
        let events = idp.audit.list(0, 2)?;
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.tenant, "acme");
        assert_eq!(event.actor, "alice");
        assert_eq!(event.action, "oidc:RefreshReplayKilledFamily");
        assert_eq!(event.target, "family");
        assert_eq!(event.outcome, "denied");
    }
    Ok(())
}

#[tokio::test]
async fn wrong_client_and_expired_tokens_are_denied_before_replay_handling() -> Result<()> {
    let h = replay_fixture().await?;
    let idp = &h.svc.idp;
    for (client, expiry) in [("other", now_secs() + 3600), ("client", now_secs())] {
        seed_consumed(idp, true, expiry)?;
        assert!(matches!(
            idp.refresh_token("token", client),
            Err(Error::Unauthorized)
        ));
        assert!(!family_revoked(idp)?);
        assert!(idp.audit.list(0, 1)?.is_empty());
    }
    Ok(())
}
