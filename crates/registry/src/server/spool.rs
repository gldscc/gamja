use super::*;
use tokio::io::AsyncWriteExt;
pub(crate) struct Spool {
    file: Option<tempfile::NamedTempFile>,
    pub bytes: u64,
    state: Arc<State>,
    charged: bool,
}
impl Spool {
    pub async fn receive(state: Arc<State>, mut body: Incoming, limit: u64) -> Result<Self> {
        let mut out = Self {
            file: None,
            bytes: 0,
            state,
            charged: true,
        };
        let mut writer = None;
        while let Some(frame) = body.frame().await {
            let frame =
                frame.map_err(|_| Error::new(400, "SIZE_INVALID", "incomplete upload body"))?;
            if let Ok(data) = frame.into_data() {
                let size = data.len() as u64;
                if size == 0 {
                    continue;
                }
                if out.bytes.checked_add(size).is_none_or(|size| size > limit) {
                    return Err(Error::new(
                        413,
                        "SIZE_INVALID",
                        "upload request exceeds configured limit",
                    ));
                }
                out.state
                    .used
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                        used.checked_add(size)
                            .filter(|used| *used <= out.state.config.max_spool_bytes)
                    })
                    .map_err(|_| Error::busy())?;
                out.bytes += size;
                let active_writer = match &mut writer {
                    Some(writer) => writer,
                    None => {
                        let file = tempfile::NamedTempFile::new_in(
                            out.state.config.spool_dir.join("temporary"),
                        )?;
                        let next = tokio::fs::File::from_std(file.reopen()?);
                        out.file = Some(file);
                        writer.insert(next)
                    }
                };
                active_writer.write_all(&data).await?;
            }
        }
        if let Some(writer) = &mut writer {
            writer.flush().await?;
        }
        drop(writer);
        Ok(out)
    }
    pub fn transfer(&mut self) {
        self.charged = false;
    }
    pub fn reader(&self) -> std::io::Result<std::fs::File> {
        self.file
            .as_ref()
            .ok_or_else(|| std::io::Error::other("empty spool has no file"))?
            .reopen()
    }
}
impl Drop for Spool {
    fn drop(&mut self) {
        if self.charged {
            self.state.used.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}
