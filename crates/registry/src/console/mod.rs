//! Weak console handle: metadata requests share registry admission and cannot create an owner cycle.
mod detail;
use crate::{
    manifest::{self, Record, Tag},
    server::{Gateway, State},
    storage, wire,
};
use contracts::registry::{Image, Manifest, Page, Registry};
use model::{Error, Result};
use std::sync::{Arc, Weak, atomic::Ordering};
#[derive(Clone)]
pub struct Console {
    state: Weak<State>,
}
impl Gateway {
    pub fn console(&self) -> Console {
        Console {
            state: Arc::downgrade(&self.state),
        }
    }
}
fn error(e: wire::Error) -> Error {
    match e.status {
        404 => Error::NotFound,
        401 | 403 => Error::Unauthorized,
        400 => Error::InvalidArgument("invalid registry request"),
        409 | 412 => Error::Conflict("registry reference changed or already exists".into()),
        413 | 429 => Error::ResourceExhausted("registry metadata budget exhausted".into()),
        _ => Error::Backend(Box::new(std::io::Error::other(e.message))),
    }
}
impl Console {
    fn work<T>(&self, bytes: usize, f: impl FnOnce(&State) -> wire::Result<T>) -> Result<T> {
        let state = self.state.upgrade().ok_or(Error::NotFound)?;
        if state.closed.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("registry is draining".into()));
        }
        let _worker = state
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("registry workers busy".into()))?;
        let _memory = state
            .memory
            .clone()
            .try_acquire_many_owned(bytes as u32)
            .map_err(|_| Error::ResourceExhausted("registry memory busy".into()))?;
        let _external = state
            .config
            .memory_reserve
            .as_ref()
            .map(|r| r(bytes))
            .transpose()?;
        f(&state).map_err(error)
    }
}
fn bounds(after: Option<&str>, limit: usize) -> Result<()> {
    if !(1..=64).contains(&limit) || after.is_some_and(|s| s.len() > 1024) {
        return Err(Error::InvalidArgument("invalid registry page"));
    }
    Ok(())
}
fn image(reference: String, r: Record, raw: &[u8]) -> wire::Result<Image> {
    wire::digest(&r.digest)?;
    if r.media.len() > 256 {
        return Err(wire::Error::new(500, "UNKNOWN", "invalid media type"));
    }
    Ok(Image {
        reference,
        digest: r.digest,
        revision: manifest::revision(raw),
        media_type: r.media,
        manifest_bytes: r.size,
    })
}
impl Registry for Console {
    fn repositories(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<String>> {
        bounds(after, limit)?;
        if prefix.len() > 255
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b))
        {
            return Err(Error::InvalidArgument("invalid repository prefix"));
        }
        self.work(64 * 1024, |state| {
            if let Some(after) = after {
                wire::repository(after)?;
            }
            let cursor = after.map(|s| format!("repo/{}", hex::encode(s)));
            let start = format!("repo/{}", hex::encode(prefix));
            let page = state.records.list(&start, cursor.as_deref(), limit)?;
            let mut items = Vec::new();
            for key in page.keys {
                let raw = state
                    .records
                    .load(&key)?
                    .ok_or_else(|| wire::Error::new(500, "UNKNOWN", "repository marker missing"))?;
                if raw.len() > 255 {
                    return Err(wire::Error::new(
                        500,
                        "UNKNOWN",
                        "invalid repository marker",
                    ));
                }
                let name = std::str::from_utf8(&raw)
                    .map_err(|_| wire::Error::new(500, "UNKNOWN", "invalid repository name"))?;
                wire::repository(name)?;
                items.push(name.into());
            }
            let next_cursor = page.next_cursor.and_then(|_| items.last().cloned());
            Ok(Page { items, next_cursor })
        })
    }
    fn images(
        &self,
        repo: &str,
        manifests: bool,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<Image>> {
        bounds(after, limit)?;
        self.work(128 * 1024, |state| {
            wire::repository(repo)?;
            if !storage::repo_exists(state, repo)? {
                return Err(wire::Error::new(404, "NAME_UNKNOWN", "repository unknown"));
            }
            let prefix = if manifests {
                format!("m/{}/", hex::encode(repo))
            } else {
                manifest::tprefix(repo)
            };
            if let Some(last) = after
                && !last.starts_with(&prefix)
            {
                return Err(wire::Error::new(400, "UNKNOWN", "invalid registry cursor"));
            }
            let mut cursor = after.map(str::to_owned);
            let mut items = Vec::new();
            let mut more = false;
            let mut scanned = 0;
            while items.len() < limit && scanned < 256 {
                let page = state.records.list(
                    &prefix,
                    cursor.as_deref(),
                    (limit - items.len()).max(1).min(256 - scanned),
                )?;
                if page.keys.is_empty() {
                    more = false;
                    break;
                }
                for key in page.keys {
                    cursor = Some(key.clone());
                    scanned += 1;
                    if manifests {
                        if let Some((record, raw)) = storage::load::<Record>(state, &key)? {
                            items.push(image(record.digest.clone(), record, &raw)?);
                        }
                    } else if let Some((tag, raw)) = storage::load::<Tag>(state, &key)? {
                        wire::digest(&tag.digest)?;
                        if !wire::tag(&tag.name) {
                            return Err(wire::Error::new(500, "UNKNOWN", "invalid tag"));
                        }
                        if let Ok(record) = manifest::by_digest(state, repo, &tag.digest)
                            && record.incarnation == tag.incarnation
                        {
                            items.push(image(tag.name, record, &raw)?);
                        }
                    }
                }
                more = page.next_cursor.is_some();
                if !more {
                    break;
                }
            }
            Ok(Page {
                items,
                next_cursor: if more { cursor } else { None },
            })
        })
    }
    fn manifest(&self, repo: &str, reference: &str) -> Result<Manifest> {
        self.work(2 * 1024 * 1024, |state| {
            detail::read(state, repo, reference)
        })
    }
    fn create_repository(&self, repo: &str) -> Result<()> {
        self.work(4096, |state| {
            wire::repository(repo)?;
            let key = format!("repo/{}", hex::encode(repo));
            state.records.apply(&[contracts::StateMutation {
                key,
                condition: contracts::StateCondition::Missing,
                value: Some(repo.as_bytes().to_vec()),
            }])?;
            Ok(())
        })
    }
    fn delete(&self, repo: &str, reference: &str, revision: &str) -> Result<()> {
        self.work(8192, |state| {
            wire::repository(repo)?;
            if revision.len() != 64 {
                return Err(wire::Error::new(
                    400,
                    "UNKNOWN",
                    "expected registry revision required",
                ));
            }
            manifest::remove(state, repo, reference, Some(revision))
        })
    }
}
