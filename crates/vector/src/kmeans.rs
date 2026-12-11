//! Bounded K-means++ / Lloyd trainer for coarse IVF centroids.

#![forbid(unsafe_code)]

use crate::{DistanceMetric, Error, Result, simd};

/// Configuration for deterministic bounded K-means++ / Lloyd training.
#[derive(Debug, Clone, Copy)]
pub struct KmeansConfig {
    pub nlist: usize,
    pub max_iters: usize,
    pub seed: u64,
    pub max_train_samples: usize,
    pub tolerance: f32,
    pub metric: DistanceMetric,
}

impl KmeansConfig {
    /// Creates default K-means configuration for `nlist` centroids.
    pub fn new(nlist: usize) -> Self {
        Self {
            nlist,
            max_iters: 20,
            seed: 0x517c_c1b7_2722_0a95,
            max_train_samples: 65_536,
            tolerance: 1e-5,
            metric: DistanceMetric::L2,
        }
    }
}

/// Trained coarse IVF centroid codebook.
#[derive(Debug, Clone)]
pub struct KmeansModel {
    pub dim: usize,
    pub nlist: usize,
    pub metric: DistanceMetric,
    pub centroids: Vec<f32>,
    pub iters: usize,
    pub inertia: f64,
}

impl KmeansModel {
    /// Returns the centroid slice for cluster `list_idx`.
    pub fn centroid(&self, list_idx: usize) -> &[f32] {
        let start = list_idx * self.dim;
        &self.centroids[start..start + self.dim]
    }

    /// Assigns `vec` to its nearest centroid index.
    pub fn assign_nearest(&self, vec: &[f32]) -> usize {
        let mut best_idx = 0usize;
        let mut best_dist = f32::INFINITY;
        for list_idx in 0..self.nlist {
            let d = centroid_distance(self.metric, vec, self.centroid(list_idx));
            if d < best_dist {
                best_dist = d;
                best_idx = list_idx;
            }
        }
        best_idx
    }

    /// Populates `out` with the top `nprobe` nearest `(distance, list_idx)` centroids.
    pub fn top_nprobe(&self, query: &[f32], nprobe: usize, out: &mut Vec<(f32, usize)>) {
        out.clear();
        let probe = nprobe.min(self.nlist);
        if probe == 0 {
            return;
        }
        for list_idx in 0..self.nlist {
            let d = centroid_distance(self.metric, query, self.centroid(list_idx));
            out.push((d, list_idx));
        }
        if probe < out.len() {
            out.select_nth_unstable_by(probe - 1, |a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            out.truncate(probe);
        }
        out.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
    }
}

/// Trains `config.nlist` coarse centroids over `vectors` (flattened `num_vectors * dim`).
pub fn train_kmeans(vectors: &[f32], dim: usize, config: &KmeansConfig) -> Result<KmeansModel> {
    if dim == 0 {
        return Err(Error::InvalidArgument(
            "vector dimension must be >= 1".into(),
        ));
    }
    if !vectors.len().is_multiple_of(dim) {
        return Err(Error::InvalidArgument(
            "vectors length must be a multiple of dim".into(),
        ));
    }
    let total_vecs = vectors.len() / dim;
    if config.nlist == 0 || total_vecs < config.nlist {
        return Err(Error::InvalidArgument(
            "nlist must be >= 1 and <= number of vectors".into(),
        ));
    }

    let mut rng = SplitMix64::new(config.seed);
    let sample_indices = select_samples(total_vecs, config.max_train_samples, &mut rng);
    let samples = TrainingSamples::new(vectors, sample_indices, dim, config.metric);
    let n_train = samples.len();

    let mut centroids = init_kmeans_pp(&samples, config.nlist, &mut rng);
    if config.metric == DistanceMetric::Cosine {
        for chunk in centroids.chunks_exact_mut(dim) {
            crate::normalize_l2_in_place(chunk);
        }
    }

    let mut accum = vec![0.0f64; config.nlist * dim];
    let mut counts = vec![0usize; config.nlist];
    let mut prev_centroids = vec![0.0f32; config.nlist * dim];
    let mut iters = 0usize;
    let mut inertia = 0.0f64;

    for iter in 0..config.max_iters {
        iters = iter + 1;
        prev_centroids.copy_from_slice(&centroids);
        accum.fill(0.0);
        counts.fill(0);
        inertia = 0.0;

        let mut worst_idx = 0usize;
        // Dot distances are negative inner products and have no finite lower bound.
        let mut worst_dist = f32::NEG_INFINITY;

        for i in 0..n_train {
            let v = samples.row(i);
            let mut best_c = 0usize;
            let mut best_d = f32::INFINITY;
            for c in 0..config.nlist {
                let d = centroid_distance(config.metric, v, &centroids[c * dim..(c + 1) * dim]);
                if d < best_d {
                    best_d = d;
                    best_c = c;
                }
            }
            inertia += best_d as f64;
            counts[best_c] += 1;
            let acc_c = &mut accum[best_c * dim..(best_c + 1) * dim];
            for (dst, &val) in acc_c.iter_mut().zip(v.iter()) {
                *dst += val as f64;
            }
            if best_d > worst_dist {
                worst_dist = best_d;
                worst_idx = i;
            }
        }

        for c in 0..config.nlist {
            let dst = &mut centroids[c * dim..(c + 1) * dim];
            if counts[c] == 0 {
                // Deterministic empty-cluster recovery using highest-error sample.
                let src = samples.row(worst_idx);
                dst.copy_from_slice(src);
                worst_idx = (worst_idx + 1) % n_train;
            } else {
                let inv = 1.0 / (counts[c] as f64);
                let acc_c = &accum[c * dim..(c + 1) * dim];
                for (out, &sum) in dst.iter_mut().zip(acc_c.iter()) {
                    *out = (sum * inv) as f32;
                }
                if config.metric == DistanceMetric::Cosine {
                    crate::normalize_l2_in_place(dst);
                }
            }
        }

        let mut max_shift = 0.0f32;
        for c in 0..config.nlist {
            let shift = simd::l2_squared_f32(
                &centroids[c * dim..(c + 1) * dim],
                &prev_centroids[c * dim..(c + 1) * dim],
            );
            max_shift = max_shift.max(shift);
        }
        if max_shift <= config.tolerance {
            break;
        }
    }

    Ok(KmeansModel {
        dim,
        nlist: config.nlist,
        metric: config.metric,
        centroids,
        iters,
        inertia,
    })
}

#[inline]
fn centroid_distance(metric: DistanceMetric, a: &[f32], b: &[f32]) -> f32 {
    match metric {
        DistanceMetric::L2 => simd::l2_squared_f32(a, b),
        DistanceMetric::Cosine => simd::cosine_distance_f32(a, b),
        DistanceMetric::Dot => -simd::dot_f32(a, b),
    }
}

/// A stable sample order over resident vectors, or owned rows when cosine
/// normalization requires mutation. The trainer reads both through one view.
struct TrainingSamples<'a> {
    rows: SampleRows<'a>,
    dim: usize,
}

enum SampleRows<'a> {
    Indexed {
        vectors: &'a [f32],
        indices: Vec<usize>,
    },
    Normalized(Vec<f32>),
}

impl<'a> TrainingSamples<'a> {
    fn new(vectors: &'a [f32], indices: Vec<usize>, dim: usize, metric: DistanceMetric) -> Self {
        let rows = if metric == DistanceMetric::Cosine {
            let mut normalized = Vec::with_capacity(indices.len() * dim);
            for idx in indices {
                let start = normalized.len();
                normalized.extend_from_slice(&vectors[idx * dim..(idx + 1) * dim]);
                crate::normalize_l2_in_place(&mut normalized[start..]);
            }
            SampleRows::Normalized(normalized)
        } else {
            SampleRows::Indexed { vectors, indices }
        };
        Self { rows, dim }
    }

    fn len(&self) -> usize {
        match &self.rows {
            SampleRows::Indexed { indices, .. } => indices.len(),
            SampleRows::Normalized(vectors) => vectors.len() / self.dim,
        }
    }

    #[inline]
    fn row(&self, i: usize) -> &[f32] {
        let (vectors, idx) = match &self.rows {
            SampleRows::Indexed { vectors, indices } => (*vectors, indices[i]),
            SampleRows::Normalized(vectors) => (vectors.as_slice(), i),
        };
        &vectors[idx * self.dim..(idx + 1) * self.dim]
    }
}

fn init_kmeans_pp(samples: &TrainingSamples<'_>, nlist: usize, rng: &mut SplitMix64) -> Vec<f32> {
    let dim = samples.dim;
    let n_train = samples.len();
    let mut centroids = Vec::with_capacity(nlist * dim);
    let first = (rng.next_u64() as usize) % n_train;
    centroids.extend_from_slice(samples.row(first));

    let mut min_dist_sq = vec![f32::INFINITY; n_train];
    for c in 1..nlist {
        let last_centroid = &centroids[(c - 1) * dim..c * dim];
        let mut total_weight = 0.0f64;
        for (i, d_min) in min_dist_sq.iter_mut().enumerate() {
            let d = simd::l2_squared_f32(samples.row(i), last_centroid);
            if d < *d_min {
                *d_min = d;
            }
            total_weight += (*d_min).max(0.0) as f64;
        }
        let chosen = if total_weight > 0.0 && total_weight.is_finite() {
            let target = rng.next_unit_f64() * total_weight;
            let mut acc = 0.0f64;
            let mut pick = n_train - 1;
            for (i, &w) in min_dist_sq.iter().enumerate() {
                acc += w.max(0.0) as f64;
                if acc >= target {
                    pick = i;
                    break;
                }
            }
            pick
        } else {
            c % n_train
        };
        centroids.extend_from_slice(samples.row(chosen));
    }
    centroids
}

fn select_samples(total: usize, max_samples: usize, rng: &mut SplitMix64) -> Vec<usize> {
    if total <= max_samples || max_samples == 0 {
        return (0..total).collect();
    }
    // Reservoir sampling (Algorithm R) for uniform bounded subset.
    let mut res: Vec<usize> = (0..max_samples).collect();
    for i in max_samples..total {
        let j = (rng.next_u64() as usize) % (i + 1);
        if j < max_samples {
            res[j] = i;
        }
    }
    res
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_unit_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }
}
