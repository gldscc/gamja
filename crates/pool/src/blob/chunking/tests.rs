use super::*;
use model::{
    ChunkId,
    cdc::{MAX_BYTES, MIN_BYTES, TARGET_BYTES},
};
use std::io;

struct Fragmented<'a> {
    bytes: &'a [u8],
    step: usize,
}
impl Read for Fragmented<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = output.len().min(self.bytes.len()).min(self.step);
        output[..count].copy_from_slice(&self.bytes[..count]);
        self.bytes = &self.bytes[count..];
        Ok(count)
    }
}

#[test]
fn resident_slice_matches_stream_boundaries_and_hashes_across_windows_and_fragmentation() {
    let sizes = [
        0,
        1,
        MIN_BYTES - 1,
        MIN_BYTES,
        MIN_BYTES + 1,
        TARGET_BYTES - 1,
        TARGET_BYTES,
        TARGET_BYTES + 1,
        MAX_BYTES - 1,
        MAX_BYTES,
        MAX_BYTES + 1,
        4 * MAX_BYTES - 1,
        4 * MAX_BYTES,
        4 * MAX_BYTES + 1,
    ];
    for pattern in 0..4 {
        let mut source = vec![0; 4 * MAX_BYTES + 1];
        let mut random = 0x7ab1_3f91_1111_abcdu64;
        for (index, byte) in source.iter_mut().enumerate() {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            *byte = match pattern {
                0 => random as u8,
                1 => 0,
                2 => 255,
                _ => (index % 251) as u8,
            };
        }
        for size in sizes {
            let bytes = &source[..size];
            let mut expected = Vec::new();
            slice(bytes, |chunk| {
                let offset = chunk.as_ptr() as usize - bytes.as_ptr() as usize;
                assert!(offset + chunk.len() <= bytes.len());
                expected.push((chunk.len(), ChunkId::from_bytes(chunk)));
                Ok(())
            })
            .unwrap();
            for step in [17, 65521, MAX_BYTES] {
                let mut actual = Vec::new();
                stream(&mut Fragmented { bytes, step }, |chunk| {
                    actual.push((chunk.len(), ChunkId::from_bytes(chunk)));
                    Ok(())
                })
                .unwrap();
                assert_eq!(
                    actual, expected,
                    "pattern {pattern}, size {size}, step {step}"
                );
            }
        }
    }

    // Both slice and stream stop at the exact same failing callback.
    let bytes = vec![0; 4 * MAX_BYTES + 1];
    let (mut borrowed, mut streamed) = (Vec::new(), Vec::new());
    let fail = || Error::InvalidArgument("injected chunk consumer failure".into());
    assert!(
        slice(&bytes, |c| {
            borrowed.push(c.len());
            if borrowed.len() == 3 {
                Err(fail())
            } else {
                Ok(())
            }
        })
        .is_err()
    );
    assert!(
        stream(&mut &bytes[..], |c| {
            streamed.push(c.len());
            if streamed.len() == 3 {
                Err(fail())
            } else {
                Ok(())
            }
        })
        .is_err()
    );
    assert_eq!(borrowed, streamed);
    assert_eq!(borrowed.len(), 3);
}
