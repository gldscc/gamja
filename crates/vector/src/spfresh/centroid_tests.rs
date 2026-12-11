use super::{CentroidDirectory, DirEntry, PostingListId, SpfreshConfig};
use crate::{DistanceMetric, QuantizerKind};

const METRICS: [DistanceMetric; 3] = [
    DistanceMetric::L2,
    DistanceMetric::Cosine,
    DistanceMetric::Dot,
];
const ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

fn entry(list_id: PostingListId, centroid: &[f32]) -> DirEntry {
    DirEntry {
        list_id,
        version: 1,
        count: 1,
        centroid: centroid.to_vec(),
    }
}

fn assert_permutations(
    dir: &mut CentroidDirectory,
    query: &[f32],
    entries: &[DirEntry; 3],
    expected: PostingListId,
) {
    let mut probes = Vec::new();
    for order in ORDERS {
        dir.entries = order.map(|i| entries[i].clone()).into();
        assert_eq!(
            dir.assign_nearest(query),
            Some(expected),
            "assignment: {:?}, {order:?}, query={query:?}, entries={entries:?}",
            dir.config.metric,
        );
        dir.top_nprobe(query, 1, &mut probes);
        assert_eq!(probes.len(), 1);
        assert_eq!(
            probes[0].1, expected,
            "probe: {:?}, {order:?}, query={query:?}, entries={entries:?}",
            dir.config.metric,
        );
        dir.top_nprobe(query, entries.len(), &mut probes);
        assert_eq!(probes.len(), entries.len());
        assert_eq!(probes[0].1, expected);
    }
}

#[test]
fn strictly_closer_centroid_wins_regardless_of_list_id() {
    let query = [1.0, 0.0];
    for metric in METRICS {
        let mut dir =
            CentroidDirectory::new(SpfreshConfig::new(2, metric, QuantizerKind::Float32)).unwrap();
        // Distances strictly decrease as list IDs increase for every metric.
        let entries = [
            entry(1, &[0.0, 1.0]),
            entry(5, &[0.5, 1.0]),
            entry(42, &[1.0, 0.0]),
        ];
        assert_permutations(&mut dir, &query, &entries, 42);

        let entries = [
            entry(1, &[1.0, 0.0]),
            entry(5, &[0.5, 1.0]),
            entry(42, &[0.0, 1.0]),
        ];
        assert_permutations(&mut dir, &query, &entries, 1);
    }
}

#[test]
fn equal_distance_chooses_smaller_of_the_nearest_list_ids() {
    let query = [1.0, 0.0];
    for metric in METRICS {
        let mut dir =
            CentroidDirectory::new(SpfreshConfig::new(2, metric, QuantizerKind::Float32)).unwrap();
        // The two closest centroids tie, but neither has the globally smallest ID.
        let entries = [
            entry(1, &[0.0, 1.0]),
            entry(5, &[1.0, -1.0]),
            entry(42, &[1.0, 1.0]),
        ];
        assert_permutations(&mut dir, &query, &entries, 5);
    }
}

#[test]
fn assignment_agrees_with_first_probe_for_finite_vectors_under_every_permutation() {
    // Exhaustive finite 2-D fixtures include zero norms, ties, negative dot
    // products, subnormals, and finite inputs whose distance can overflow.
    let points = [
        [-1.0, -1.0],
        [-1.0, 0.0],
        [-0.0, 0.0],
        [0.0, 1.0],
        [1.0, 0.0],
        [1.0, 1.0],
        [f32::from_bits(1), -f32::from_bits(1)],
        [f32::MAX, -f32::MAX],
        [f32::MAX, f32::MAX],
    ];
    for metric in METRICS {
        let mut dir =
            CentroidDirectory::new(SpfreshConfig::new(2, metric, QuantizerKind::Float32)).unwrap();
        let mut probes = Vec::new();
        for query in points {
            for a in points {
                for b in points {
                    for c in points {
                        let entries = [entry(1, &a), entry(5, &b), entry(42, &c)];
                        dir.entries = entries.to_vec();
                        dir.top_nprobe(&query, 1, &mut probes);
                        let expected = probes[0].1;
                        assert_permutations(&mut dir, &query, &entries, expected);
                    }
                }
            }
        }
    }
}

#[test]
fn assignment_and_probe_share_empty_and_dimension_boundaries() {
    let query = [1.0, 0.0];
    for metric in METRICS {
        let mut dir =
            CentroidDirectory::new(SpfreshConfig::new(2, metric, QuantizerKind::Float32)).unwrap();
        let mut probes = vec![(0.0, 99)];
        assert_eq!(dir.assign_nearest(&query), None);
        dir.top_nprobe(&query, 1, &mut probes);
        assert!(probes.is_empty());

        dir.entries = vec![entry(1, &[1.0]), entry(5, &[])];
        assert_eq!(dir.assign_nearest(&query), None);
        dir.top_nprobe(&query, 1, &mut probes);
        assert!(probes.is_empty());

        dir.entries.push(entry(42, &query));
        assert_eq!(dir.assign_nearest(&query), Some(42));
        dir.top_nprobe(&query, 1, &mut probes);
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].1, 42);

        assert_eq!(dir.assign_nearest(&query[..1]), None);
        dir.top_nprobe(&query[..1], 1, &mut probes);
        assert!(probes.is_empty());
    }
}
