use super::super::{
    codec::{self, Decoder, Header},
    mutate::balanced_split,
    node::{Child, Entry, Key, KeyRef, Node},
};
use crate::{Result, page::PageWrite};

pub(super) struct Tail {
    payload: Vec<u8>,
    count: usize,
    min: Key,
}
/// Keep at most one full branch page unflushed so only the final two pages need balancing.
/// Dense append tails retain the original streaming packing path.
pub(super) struct Branches {
    level: u8,
    payload: Vec<u8>,
    count: usize,
    min: Option<Key>,
    tail: Option<Tail>,
    balance: bool,
    out: Vec<Child>,
}
impl Branches {
    pub fn new(level: u8) -> Self {
        Self::with_balance(level, false)
    }
    pub fn with_balance(level: u8, balance: bool) -> Self {
        Self {
            level,
            payload: Vec::with_capacity(codec::BODY_BYTES),
            count: 0,
            min: None,
            tail: None,
            balance,
            out: Vec::new(),
        }
    }
    pub fn push<W: PageWrite + ?Sized>(&mut self, writer: &mut W, child: Child) -> Result<()> {
        if child.level + 1 != self.level {
            return Err(codec::corrupt("batch child level mismatch"));
        }
        if self.count != 0 && self.payload.len() + child.size() > codec::BODY_BYTES {
            self.flush(writer)?;
        }
        if self.count == 0 {
            self.min = Some(child.min.clone());
        }
        child.min.encode(&mut self.payload);
        self.payload.extend_from_slice(&child.address.encode());
        self.count += 1;
        Ok(())
    }
    fn emit<W: PageWrite + ?Sized>(
        &mut self,
        writer: &mut W,
        min: Key,
        count: usize,
        payload: &[u8],
    ) -> Result<()> {
        let page = codec::encode(
            Header {
                kind: codec::BRANCH,
                level: self.level,
                count,
                used: payload.len(),
            },
            payload,
        )?;
        let address = writer.append_page(&page)?;
        codec::address(address)?;
        self.out.push(Child {
            min,
            address,
            level: self.level,
        });
        Ok(())
    }
    fn flush<W: PageWrite + ?Sized>(&mut self, writer: &mut W) -> Result<()> {
        if self.count == 0 {
            return Ok(());
        }
        let tail = Tail {
            payload: std::mem::take(&mut self.payload),
            count: std::mem::take(&mut self.count),
            min: self
                .min
                .take()
                .ok_or_else(|| codec::corrupt("batch branch lacks minimum"))?,
        };
        let ready = if self.balance {
            self.tail.replace(tail)
        } else {
            Some(tail)
        };
        if let Some(mut ready) = ready {
            self.emit(writer, ready.min, ready.count, &ready.payload)?;
            ready.payload.clear();
            self.payload = ready.payload;
        } else {
            self.payload = Vec::with_capacity(codec::BODY_BYTES);
        }
        Ok(())
    }
    pub fn finish<W: PageWrite + ?Sized>(mut self, writer: &mut W) -> Result<Vec<Child>> {
        if let Some(mut tail) = self.tail.take() {
            if self.count == 0 {
                self.emit(writer, tail.min, tail.count, &tail.payload)?;
            } else {
                let total = tail.count + self.count;
                tail.payload.reserve_exact(self.payload.len());
                tail.payload.extend_from_slice(&self.payload);
                drop(std::mem::take(&mut self.payload));
                // The old page boundary is always feasible; choose the closest byte balance.
                let mut decoder = Decoder::new(&tail.payload);
                let mut best = None;
                for count in 1..=total {
                    KeyRef::decode(&mut decoder)?;
                    decoder.address()?;
                    let offset = decoder.position();
                    if count < total
                        && offset <= codec::BODY_BYTES
                        && tail.payload.len() - offset <= codec::BODY_BYTES
                    {
                        let distance = offset.abs_diff(tail.payload.len() - offset);
                        if best.is_none_or(|(_, _, d)| distance < d) {
                            best = Some((offset, count, distance));
                        }
                    }
                }
                decoder.finish()?;
                let (offset, count, _) =
                    best.ok_or_else(|| codec::corrupt("branch tail cannot split within bounds"))?;
                let right = KeyRef::decode(&mut Decoder::new(&tail.payload[offset..]))?.owned();
                self.emit(writer, tail.min, count, &tail.payload[..offset])?;
                self.emit(writer, right, total - count, &tail.payload[offset..])?;
            }
        } else if self.count != 0 {
            let min = self
                .min
                .take()
                .ok_or_else(|| codec::corrupt("batch branch lacks minimum"))?;
            let payload = std::mem::take(&mut self.payload);
            self.emit(writer, min, self.count, &payload)?;
        }
        Ok(self.out)
    }

    pub(super) fn finish_root<W: PageWrite + ?Sized>(
        self,
        writer: &mut W,
    ) -> Result<(Vec<Child>, bool)> {
        if self.out.is_empty() && self.tail.is_none() && self.count == 1 {
            let mut decoder = Decoder::new(&self.payload);
            let min = KeyRef::decode(&mut decoder)?.owned();
            let address = decoder.address()?;
            decoder.finish()?;
            return Ok((
                vec![Child {
                    min,
                    address,
                    level: self.level - 1,
                }],
                true,
            ));
        }
        Ok((self.finish(writer)?, false))
    }
}
pub(super) fn leaves<W: PageWrite + ?Sized>(
    writer: &mut W,
    entries: Vec<Entry>,
    balance: bool,
) -> Result<Vec<Child>> {
    let total: usize = entries.iter().map(Entry::size).sum();
    if total <= codec::BODY_BYTES {
        return if entries.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(vec![Node::Leaf(entries).write(writer)?])
        };
    }
    let mut ends = Vec::new();
    let mut used = 0;
    for (index, entry) in entries.iter().enumerate() {
        if used + entry.size() > codec::BODY_BYTES && used != 0 {
            ends.push(index);
            used = 0;
        }
        used += entry.size();
    }
    ends.push(entries.len());
    if balance && ends.len() >= 2 {
        let start = if ends.len() > 2 {
            ends[ends.len() - 3]
        } else {
            0
        };
        let split = balanced_split(entries[start..].iter().map(Entry::size))
            .ok_or_else(|| codec::corrupt("leaf tail cannot split within bounds"))?;
        let index = ends.len() - 2;
        ends[index] = start + split;
    }
    let mut out = Vec::with_capacity(ends.len());
    let mut iter = entries.into_iter();
    let mut start = 0;
    for end in ends {
        let page = iter.by_ref().take(end - start).collect();
        out.push(Node::Leaf(page).write(writer)?);
        start = end;
    }
    Ok(out)
}
