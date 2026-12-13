use super::{MAX_MEASURED_BYTES, MAX_SAMPLE_BYTES, MAX_SAMPLES, MeasurementError};
use serde::Serialize;

const HISTOGRAM_THRESHOLD: usize = 256;
const SMALL_PAIR_THRESHOLD: usize = 16;
const SMALL_PAIR_CAPACITY: usize = SMALL_PAIR_THRESHOLD - 1;
const MEDIUM_PAIR_CAPACITY: usize = 512;

/// Byte-frequency and local-order measurements over explicit message samples
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ByteProfile {
    /// Number of samples in the request
    pub sample_count: usize,
    /// Sample lengths in the same order as the supplied inputs
    pub sample_lengths: Vec<usize>,
    /// Total retained sample bytes
    pub total_bytes: usize,
    /// Occurrence count for every byte value from 0 through 255
    pub byte_counts: Vec<u64>,
    /// One-bit counts in least-significant-bit-first order
    pub bit_ones: [u64; 8],
    /// Count of ASCII uppercase letters
    pub ascii_uppercase: u64,
    /// Count of ASCII lowercase letters
    pub ascii_lowercase: u64,
    /// Count of ASCII decimal digits
    pub ascii_digits: u64,
    /// Count of ASCII whitespace bytes
    pub ascii_whitespace: u64,
    /// Count of printable ASCII bytes
    pub ascii_printable: u64,
    /// Equal adjacent byte pairs within each sample, excluding sample boundaries
    pub adjacent_equal_pairs: u64,
    /// Distinct ordered adjacent-byte pairs across all samples
    pub distinct_adjacent_pairs: u64,
}

/// Measure literal byte counts, bit positions, ASCII classes, and adjacent pairs
///
/// Empty samples are valid and remain visible in the sample length list. The
/// function assigns no encryption, compression, or protocol meaning to counts
///
/// # Errors
/// Returns an error for an empty request or a sample, request-count, or byte limit
pub fn measure_bytes(samples: &[&[u8]]) -> Result<ByteProfile, MeasurementError> {
    validate_sample_count(samples.len())?;
    let mut profile = empty_profile(samples.len());
    for sample in samples {
        record_sample(sample, &mut profile)?;
    }
    if profile.total_bytes == 0 {
        return Ok(profile);
    }

    if profile.total_bytes >= HISTOGRAM_THRESHOLD {
        let mut seen_pairs = BitsetPairSet::default();
        for sample in samples {
            measure_sample::<_, false>(sample, &mut profile, &mut seen_pairs);
        }
        measure_histogram_totals(&mut profile);
    } else if profile.total_bytes >= SMALL_PAIR_THRESHOLD {
        let mut seen_pairs = MediumPairSet::default();
        for sample in samples {
            measure_sample::<_, true>(sample, &mut profile, &mut seen_pairs);
        }
    } else {
        let mut seen_pairs = SmallPairSet::default();
        for sample in samples {
            measure_sample::<_, true>(sample, &mut profile, &mut seen_pairs);
        }
    }
    Ok(profile)
}

const fn validate_sample_count(count: usize) -> Result<(), MeasurementError> {
    if count == 0 {
        return Err(MeasurementError::InsufficientSamples { count, minimum: 1 });
    }
    if count > MAX_SAMPLES {
        return Err(MeasurementError::TooManySamples {
            count,
            maximum: MAX_SAMPLES,
        });
    }
    Ok(())
}

fn empty_profile(sample_count: usize) -> ByteProfile {
    ByteProfile {
        sample_count,
        sample_lengths: Vec::with_capacity(sample_count),
        total_bytes: 0,
        byte_counts: vec![0; 256],
        bit_ones: [0; 8],
        ascii_uppercase: 0,
        ascii_lowercase: 0,
        ascii_digits: 0,
        ascii_whitespace: 0,
        ascii_printable: 0,
        adjacent_equal_pairs: 0,
        distinct_adjacent_pairs: 0,
    }
}

fn record_sample(sample: &[u8], profile: &mut ByteProfile) -> Result<(), MeasurementError> {
    if sample.len() > MAX_SAMPLE_BYTES {
        return Err(MeasurementError::SampleTooLarge {
            length: sample.len(),
            maximum: MAX_SAMPLE_BYTES,
        });
    }
    // Both validated limits fit together on every supported target
    let total = profile.total_bytes + sample.len();
    if total > MAX_MEASURED_BYTES {
        return Err(MeasurementError::TotalBytesExceeded {
            length: total,
            maximum: MAX_MEASURED_BYTES,
        });
    }
    profile.sample_lengths.push(sample.len());
    profile.total_bytes = total;
    Ok(())
}

fn measure_sample<P: PairSet + ?Sized, const TRACK_TOTALS: bool>(
    sample: &[u8],
    profile: &mut ByteProfile,
    seen_pairs: &mut P,
) {
    let mut previous = None;
    for byte in sample.iter().copied() {
        measure_byte::<_, TRACK_TOTALS>(byte, previous, profile, seen_pairs);
        previous = Some(byte);
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "byte and pair values fit their fixed-size tables"
)]
fn measure_byte<P: PairSet + ?Sized, const TRACK_TOTALS: bool>(
    byte: u8,
    previous: Option<u8>,
    profile: &mut ByteProfile,
    seen_pairs: &mut P,
) {
    profile.byte_counts[usize::from(byte)] += 1;
    if TRACK_TOTALS {
        for (bit, ones) in profile.bit_ones.iter_mut().enumerate() {
            if (byte >> bit) & 1 != 0 {
                *ones += 1;
            }
        }
        profile.ascii_uppercase += u64::from(byte.is_ascii_uppercase());
        profile.ascii_lowercase += u64::from(byte.is_ascii_lowercase());
        profile.ascii_digits += u64::from(byte.is_ascii_digit());
        profile.ascii_whitespace += u64::from(byte.is_ascii_whitespace());
        profile.ascii_printable += u64::from(byte.is_ascii_graphic() || byte == b' ');
    }
    if let Some(previous) = previous {
        if previous == byte {
            profile.adjacent_equal_pairs += 1;
        }
        let pair = (u16::from(previous) << 8) | u16::from(byte);
        if seen_pairs.insert(pair) {
            profile.distinct_adjacent_pairs += 1;
        }
    }
}

trait PairSet {
    fn insert(&mut self, pair: u16) -> bool;
}

struct BitsetPairSet {
    bits: [u64; 1_024],
}

impl Default for BitsetPairSet {
    fn default() -> Self {
        Self { bits: [0; 1_024] }
    }
}

impl PairSet for BitsetPairSet {
    #[expect(
        clippy::indexing_slicing,
        reason = "every u16 pair maps to one of the 1024 64-bit words"
    )]
    fn insert(&mut self, pair: u16) -> bool {
        let word = &mut self.bits[usize::from(pair >> 6)];
        let mask = 1_u64 << (pair & 63);
        let inserted = (*word & mask) == 0;
        *word |= mask;
        inserted
    }
}

struct SmallPairSet {
    values: [u16; SMALL_PAIR_CAPACITY],
    len: usize,
}

impl Default for SmallPairSet {
    fn default() -> Self {
        Self {
            values: [0; SMALL_PAIR_CAPACITY],
            len: 0,
        }
    }
}

impl PairSet for SmallPairSet {
    #[expect(
        clippy::indexing_slicing,
        reason = "small inputs contain fewer pairs than the fixed table"
    )]
    fn insert(&mut self, pair: u16) -> bool {
        if self.values[..self.len].contains(&pair) {
            return false;
        }
        // Small inputs contain fewer adjacent pairs than the fixed stack table
        self.values[self.len] = pair;
        self.len += 1;
        true
    }
}

struct MediumPairSet {
    slots: [u32; MEDIUM_PAIR_CAPACITY],
}

impl Default for MediumPairSet {
    fn default() -> Self {
        Self {
            slots: [0; MEDIUM_PAIR_CAPACITY],
        }
    }
}

impl PairSet for MediumPairSet {
    #[expect(
        clippy::indexing_slicing,
        reason = "the pair index is masked to the fixed table size"
    )]
    fn insert(&mut self, pair: u16) -> bool {
        let value = u32::from(pair) + 1;
        let hash = u32::from(pair).wrapping_mul(0x9e37_79b1);
        let mut index = usize::try_from(hash >> 23).unwrap_or(0);
        for _ in 0..MEDIUM_PAIR_CAPACITY {
            let slot = &mut self.slots[index];
            if *slot == 0 {
                *slot = value;
                return true;
            }
            if *slot == value {
                return false;
            }
            index = (index + 1) & (MEDIUM_PAIR_CAPACITY - 1);
        }
        false
    }
}

fn measure_histogram_totals(profile: &mut ByteProfile) {
    let counts = &profile.byte_counts;

    // Each bit is set in the second half of each matching block
    for (bit, ones) in profile.bit_ones.iter_mut().enumerate() {
        let stride = 1_usize << bit;
        for chunk in counts.chunks_exact(stride * 2) {
            *ones += chunk.iter().skip(stride).sum::<u64>();
        }
    }

    profile.ascii_uppercase = counts.iter().skip(usize::from(b'A')).take(26).sum();
    profile.ascii_lowercase = counts.iter().skip(usize::from(b'a')).take(26).sum();
    profile.ascii_digits = counts.iter().skip(usize::from(b'0')).take(10).sum();
    profile.ascii_printable = counts.iter().skip(usize::from(b' ')).take(95).sum();

    // ASCII whitespace excludes vertical tab
    profile.ascii_whitespace = counts
        .iter()
        .skip(usize::from(b'\t'))
        .take(2)
        .chain(counts.iter().skip(usize::from(b'\x0c')).take(2))
        .chain(counts.iter().skip(usize::from(b' ')).take(1))
        .sum();
}
