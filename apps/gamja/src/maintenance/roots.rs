use crate::backend::nfs::PersistentFiles;
use metadata::MetadataStore;
use model::{DatasetId, Error, PreparedReceipt, Result};
use std::collections::VecDeque;

pub struct Roots<'a> {
    metadata: &'a MetadataStore,
    filesystem: Option<&'a PersistentFiles>,
    phase: u8,
    object: Option<(DatasetId, String)>,
    block: Option<[u8; 16]>,
    decision: Option<[u8; 24]>,
    ready: VecDeque<PreparedReceipt>,
}
impl<'a> Roots<'a> {
    pub fn new(metadata: &'a MetadataStore, filesystem: Option<&'a PersistentFiles>) -> Self {
        Self {
            metadata,
            filesystem,
            phase: 0,
            object: None,
            block: None,
            decision: None,
            ready: VecDeque::new(),
        }
    }
    fn fill(&mut self) -> Result<()> {
        match self.phase {
            0 => {
                let page = self.metadata.scan_roots(self.object.clone(), 128)?;
                if let Some(last) = page.last() {
                    self.object = Some((last.dataset_id, last.key.clone()));
                } else {
                    self.phase = 1;
                }
                self.ready.extend(page.into_iter().map(|o| o.receipt));
            }
            1 => {
                if let Some(fs) = self.filesystem {
                    let page = fs
                        .scan_roots(self.block, 128)
                        .map_err(|e| Error::Backend(Box::new(e)))?;
                    if let Some((last, _)) = page.last() {
                        self.block = Some(*last);
                    } else {
                        self.phase = 2;
                    }
                    self.ready.extend(page.into_iter().map(|(_, r)| r));
                } else {
                    self.phase = 3;
                }
            }
            2 => {
                if let Some(fs) = self.filesystem {
                    let page = fs
                        .scan_pending_roots(self.decision, 128)
                        .map_err(|e| Error::Backend(Box::new(e)))?;
                    if let Some((last, _)) = page.last() {
                        self.decision = Some(*last);
                    } else {
                        self.phase = 3;
                    }
                    self.ready.extend(page.into_iter().map(|(_, r)| r));
                } else {
                    self.phase = 3;
                }
            }
            _ => {}
        }
        Ok(())
    }
}
impl Iterator for Roots<'_> {
    type Item = Result<PreparedReceipt>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(receipt) = self.ready.pop_front() {
                return Some(Ok(receipt));
            }
            if self.phase >= 3 {
                return None;
            }
            if let Err(e) = self.fill() {
                self.phase = 3;
                return Some(Err(e));
            }
        }
    }
}
