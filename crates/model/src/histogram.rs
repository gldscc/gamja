//! Shared histogram bucket calculations.

/// Returns the index in a 64-bucket nanosecond latency histogram.
///
/// Bucket 0 covers 0 and 1 ns. Buckets 1 through 62 have inclusive upper
/// bounds of `2^index` ns. Bucket 63 includes all values above `2^62` ns.
#[inline]
pub fn latency_bucket_index(nanos: u64) -> usize {
    (u64::BITS - nanos.saturating_sub(1).leading_zeros()).min(u64::BITS - 1) as usize
}

#[cfg(test)]
mod tests {
    use super::latency_bucket_index;

    #[test]
    fn latency_buckets_include_power_of_two_upper_bounds() {
        assert_eq!(latency_bucket_index(0), 0);
        for index in 0..=62 {
            let upper_bound = 1u64 << index;
            assert_eq!(latency_bucket_index(upper_bound), index);
            assert_eq!(latency_bucket_index(upper_bound + 1), index + 1);
        }
        assert_eq!(latency_bucket_index(1 << 63), 63);
        assert_eq!(latency_bucket_index((1 << 63) + 1), 63);
        assert_eq!(latency_bucket_index(u64::MAX), 63);
    }
}
