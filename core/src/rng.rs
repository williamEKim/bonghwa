//! Injected randomness.

/// Source of random bytes. In production this is the platform CSPRNG. In the
/// simulator and tests it is a seeded [`SplitMix64`].
pub trait RandomSource {
    /// Fills `dest` with random bytes.
    fn fill(&mut self, dest: &mut [u8]);
}

impl<R: RandomSource + ?Sized> RandomSource for &mut R {
    fn fill(&mut self, dest: &mut [u8]) {
        (**self).fill(dest);
    }
}

pub(crate) fn random_u64<R: RandomSource + ?Sized>(rng: &mut R) -> u64 {
    let mut b = [0u8; 8];
    rng.fill(&mut b);
    u64::from_le_bytes(b)
}

/// Uniform-ish value in `lo..=hi` (modulo bias is irrelevant for jitter).
pub(crate) fn random_in<R: RandomSource + ?Sized>(rng: &mut R, lo: u64, hi: u64) -> u64 {
    if hi <= lo {
        return lo;
    }
    let span = hi.saturating_sub(lo).saturating_add(1);
    lo.saturating_add(random_u64(rng).checked_rem(span).unwrap_or(0))
}

/// Random identifier that is never all-zero, even with a broken source.
pub(crate) fn random_nonzero_id<R: RandomSource + ?Sized>(rng: &mut R) -> [u8; 8] {
    for _ in 0..4 {
        let mut id = [0u8; 8];
        rng.fill(&mut id);
        if id != [0; 8] {
            return id;
        }
    }
    [0, 0, 0, 0, 0, 0, 0, 1]
}

/// Deterministic, **non-cryptographic** PRNG for the simulator and tests
/// (SplitMix64). Never use it for keys or identifiers in a real deployment.
#[cfg(any(test, feature = "sim"))]
#[derive(Debug, Clone)]
pub struct SplitMix64(u64);

#[cfg(any(test, feature = "sim"))]
impl SplitMix64 {
    /// Creates a generator from a seed.
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Next 64-bit output.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[cfg(any(test, feature = "sim"))]
impl RandomSource for SplitMix64 {
    fn fill(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            for (d, s) in chunk.iter_mut().zip(v.iter()) {
                *d = *s;
            }
        }
    }
}
