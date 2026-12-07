#![forbid(unsafe_code)]
//! SCIM user deletion hook revoking owned static IAM access keys (`AKIA...`).

use super::{STATIC_KEY_PREFIX, StaticKeyRecord};
use crate::{
    Authority,
    identity::IdentityProvider,
    records,
    scim::{ScimUserRecord, matches_scim_user},
    table_store::{AuthRecordMutation, RecordCondition},
};
use model::{ChunkId, Error, Result};

impl Authority {
    pub(crate) async fn revoke_static_keys_for_scim_user(
        &self,
        user: &ScimUserRecord,
    ) -> Result<()> {
        let max_items = self.config.limits.max_static_keys as usize;
        let mut cursor = None;
        let mut scanned = 0usize;
        loop {
            let page = self.list(STATIC_KEY_PREFIX, cursor, 128).await?;
            for key in page.keys {
                if scanned >= max_items {
                    break;
                }
                scanned += 1;
                match crate::cas::cas_mutate_authority(
                    self,
                    2,
                    "static key scim revocation contention",
                    || async {
                        let Some((mut record, raw)) =
                            self.json::<StaticKeyRecord>(key.clone()).await?
                        else {
                            return Ok(crate::cas::CasStep::Done(()));
                        };
                        if record.revoked
                            || record.owner_identity.provider == IdentityProvider::Local
                            || !matches_scim_user(user, &record.owner_identity)
                        {
                            return Ok(crate::cas::CasStep::Done(()));
                        }
                        record.revoked = true;
                        record.disabled = true;
                        Ok(crate::cas::CasStep::Apply {
                            changes: vec![AuthRecordMutation::put(
                                key.clone(),
                                RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                                records::encode(&record)?,
                            )],
                            output: (),
                        })
                    },
                )
                .await
                {
                    Ok(()) | Err(Error::ResourceExhausted(_)) => {}
                    Err(err) => return Err(err),
                }
            }
            if page.next_cursor.is_none() || scanned >= max_items {
                break;
            }
            cursor = page.next_cursor;
        }
        Ok(())
    }
}
