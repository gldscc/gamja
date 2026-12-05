#![forbid(unsafe_code)]
//! SCIM identity-lifecycle linkage cascading user deprovisioning to owned service accounts.

use super::{SA_PREFIX, ServiceAccountRecord};
use crate::{Authority, identity::IdentityProvider, records};
use contracts::{StateCondition, StateMutation};
use model::{ChunkId, Error, Result};

impl Authority {
    pub(crate) async fn revoke_service_accounts_for_scim_user(
        &self,
        user: &crate::scim::ScimUserRecord,
    ) -> Result<()> {
        let max_items = self.config.limits.max_service_accounts as usize;
        let mut cursor = None;
        let mut scanned = 0usize;
        loop {
            let page = self.list(SA_PREFIX, cursor, 128).await?;
            for key in page.keys {
                if scanned >= max_items {
                    break;
                }
                scanned += 1;
                for _ in 0..2 {
                    let Some((mut record, raw)) =
                        self.json::<ServiceAccountRecord>(key.clone()).await?
                    else {
                        break;
                    };
                    if record.revoked
                        || record.owner_identity.provider == IdentityProvider::Local
                        || !crate::scim::matches_scim_user(user, &record.owner_identity)
                    {
                        break;
                    }
                    record.revoked = true;
                    match self
                        .apply(vec![StateMutation {
                            key: key.clone(),
                            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
                            value: Some(records::encode(&record)?),
                        }])
                        .await
                    {
                        Ok(()) => break,
                        Err(Error::Conflict(_)) => continue,
                        Err(err) => return Err(err),
                    }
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
