// Small, distributed samples conservatively screen byte-uniform chunks.
pub(super) fn should_try(bytes: &[u8]) -> bool {
    const WINDOWS: usize = 16;
    const WINDOW: usize = 64;
    if bytes.len() < 32 * 1024 {
        return true;
    }
    let mut symbols = [0u64; 4];
    let mut words = [0u64; 512];
    for index in 0..WINDOWS {
        let at = index * (bytes.len() - WINDOW) / (WINDOWS - 1);
        for word in bytes[at..at + WINDOW].as_chunks::<4>().0 {
            let value = u32::from_le_bytes(*word);
            let slot = (value.wrapping_mul(0x9e37_79b9) >> 23) as usize;
            let entry = u64::from(value) + 1;
            if words[slot] == entry {
                return true;
            }
            words[slot] = entry;
            for &byte in word {
                symbols[usize::from(byte >> 6)] |= 1 << (byte & 63);
            }
        }
    }
    symbols.iter().map(|value| value.count_ones()).sum::<u32>() < 248
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_uniform_input_and_keeps_text_and_repeated_uniform_words() {
        let mut noise = vec![0; 64 * 1024];
        blake3::Hasher::new()
            .update(b"native compression probe")
            .finalize_xof()
            .fill(&mut noise);
        assert!(!should_try(&noise));
        assert!(should_try(
            &b"level=info status=200 request_id=abc123\n".repeat(2048)
        ));
        assert!(should_try(&noise[..256].repeat(256)));
        assert!(should_try(b"small payload"));
    }
}
