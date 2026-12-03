use l2_workbench::measurement::{
    ByteProfile, MAX_MEASURED_BYTES, MAX_SAMPLE_BYTES, MAX_SAMPLES, MeasurementError, measure_bytes,
};
use std::error::Error;

#[test]
#[expect(
    clippy::manual_is_ascii_check,
    reason = "explicit ranges provide an independent classification oracle"
)]
fn byte_values() -> Result<(), Box<dyn Error>> {
    for byte in u8::MIN..=u8::MAX {
        for length in [1, 256] {
            let sample = vec![byte; length];
            let count = u64::try_from(length)?;
            let profile = measure_bytes(&[&sample])?;
            let expected = ByteProfile {
                sample_count: 1,
                sample_lengths: vec![length],
                total_bytes: length,
                byte_counts: (u8::MIN..=u8::MAX)
                    .map(|value| count * u64::from(value == byte))
                    .collect(),
                bit_ones: [1_u8, 2, 4, 8, 16, 32, 64, 128]
                    .map(|mask| count * u64::from(byte & mask != 0)),
                ascii_uppercase: count * u64::from((b'A'..=b'Z').contains(&byte)),
                ascii_lowercase: count * u64::from((b'a'..=b'z').contains(&byte)),
                ascii_digits: count * u64::from((b'0'..=b'9').contains(&byte)),
                // Vertical tab is excluded by the byte API's ASCII whitespace definition
                ascii_whitespace: count
                    * u64::from([b'\t', b'\n', 0x0c, b'\r', b' '].contains(&byte)),
                ascii_printable: count * u64::from((b' '..=b'~').contains(&byte)),
                adjacent_equal_pairs: count - 1,
                distinct_adjacent_pairs: u64::from(length > 1),
            };
            assert_eq!(profile, expected, "byte {byte:#04x}, length {length}");
        }
    }
    Ok(())
}

#[test]
fn weighted_byte_totals() -> Result<(), Box<dyn Error>> {
    let all_bytes: Vec<u8> = (u8::MIN..=u8::MAX).collect();
    let extras = [0, 1, 1, 128, b'A', b'A', b'z', b'0', b'\t', 0x0b, b' '];
    let mut samples = vec![&[][..]; 256];
    samples.extend([all_bytes.as_slice(), b"", extras.as_slice()]);
    let counts = (u8::MIN..=u8::MAX)
        .map(|byte| {
            1 + extras
                .iter()
                .filter(|extra| **extra == byte)
                .map(|_| 1_u64)
                .sum::<u64>()
        })
        .collect();
    assert_eq!(
        measure_bytes(&samples)?,
        ByteProfile {
            sample_count: 259,
            sample_lengths: [vec![0; 256], vec![256, 0, 11]].concat(),
            total_bytes: 267,
            byte_counts: counts,
            bit_ones: [134, 130, 128, 131, 130, 131, 131, 129],
            ascii_uppercase: 28,
            ascii_lowercase: 27,
            ascii_digits: 11,
            ascii_whitespace: 7,
            ascii_printable: 100,
            adjacent_equal_pairs: 2,
            distinct_adjacent_pairs: 264,
        }
    );
    Ok(())
}

#[test]
fn empty_and_boundary_samples() -> Result<(), Box<dyn Error>> {
    let empty = measure_bytes(&[b"", b""])?;
    assert_eq!(
        empty,
        ByteProfile {
            sample_count: 2,
            sample_lengths: vec![0, 0],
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
    );

    let samples: [&[u8]; 7] = [b"", b"A", b"AB", b"", b"B", b"AA", b"A"];
    let profile = measure_bytes(&samples)?;
    let counts = (u8::MIN..=u8::MAX)
        .map(|byte| match byte {
            b'A' => 5,
            b'B' => 2,
            _ => 0,
        })
        .collect();
    assert_eq!(
        profile,
        ByteProfile {
            sample_count: 7,
            sample_lengths: vec![0, 1, 2, 0, 1, 2, 1],
            total_bytes: 7,
            byte_counts: counts,
            bit_ones: [5, 2, 0, 0, 0, 0, 7, 0],
            ascii_uppercase: 7,
            ascii_lowercase: 0,
            ascii_digits: 0,
            ascii_whitespace: 0,
            ascii_printable: 7,
            adjacent_equal_pairs: 1,
            distinct_adjacent_pairs: 2,
        }
    );
    Ok(())
}

#[test]
fn pair_thresholds() -> Result<(), Box<dyn Error>> {
    for length in [15_u8, 16, 63, 64, 255] {
        let sample: Vec<u8> = (u8::MIN..length).collect();
        let profile = measure_bytes(&[&sample])?;
        assert_eq!(profile.total_bytes, usize::from(length));
        assert_eq!(profile.adjacent_equal_pairs, 0);
        assert_eq!(profile.distinct_adjacent_pairs, u64::from(length - 1));
    }

    let sample: Vec<u8> = (u8::MIN..=u8::MAX).collect();
    let profile = measure_bytes(&[&sample])?;
    assert_eq!(profile.total_bytes, 256);
    assert_eq!(profile.adjacent_equal_pairs, 0);
    assert_eq!(profile.distinct_adjacent_pairs, 255);

    let repeated: Vec<_> = [0_u8, 1].into_iter().cycle().take(255).collect();
    let profile = measure_bytes(&[&repeated])?;
    assert_eq!(profile.adjacent_equal_pairs, 0);
    assert_eq!(profile.distinct_adjacent_pairs, 2);
    Ok(())
}

#[test]
fn sample_count_limits() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        measure_bytes(&[]),
        Err(MeasurementError::InsufficientSamples {
            count: 0,
            minimum: 1,
        })
    );

    let mut samples = vec![&[][..]; MAX_SAMPLES];
    let profile = measure_bytes(&samples)?;
    assert_eq!(profile.sample_count, MAX_SAMPLES);
    assert_eq!(profile.sample_lengths, vec![0; MAX_SAMPLES]);
    assert_eq!(profile.total_bytes, 0);

    // Sample count is checked before the oversized final sample
    let oversized = vec![0; MAX_SAMPLE_BYTES + 1];
    samples.push(&oversized);
    assert_eq!(
        measure_bytes(&samples),
        Err(MeasurementError::TooManySamples {
            count: MAX_SAMPLES + 1,
            maximum: MAX_SAMPLES,
        })
    );
    Ok(())
}

#[test]
fn byte_limits_and_error_order() -> Result<(), Box<dyn Error>> {
    let oversized = vec![0; MAX_SAMPLE_BYTES + 1];
    let full = oversized
        .get(..MAX_SAMPLE_BYTES)
        .ok_or("missing full-sized sample")?;
    assert_eq!(
        measure_bytes(&[&oversized]),
        Err(MeasurementError::SampleTooLarge {
            length: MAX_SAMPLE_BYTES + 1,
            maximum: MAX_SAMPLE_BYTES,
        })
    );

    let full_count = MAX_MEASURED_BYTES / MAX_SAMPLE_BYTES;
    let mut samples = vec![full; full_count];
    let profile = measure_bytes(&samples)?;
    let total = u64::try_from(MAX_MEASURED_BYTES)?;
    let mut counts = vec![0; 256];
    *counts.first_mut().ok_or("missing zero-byte count")? = total;
    assert_eq!(
        profile,
        ByteProfile {
            sample_count: full_count,
            sample_lengths: vec![MAX_SAMPLE_BYTES; full_count],
            total_bytes: MAX_MEASURED_BYTES,
            byte_counts: counts,
            bit_ones: [0; 8],
            ascii_uppercase: 0,
            ascii_lowercase: 0,
            ascii_digits: 0,
            ascii_whitespace: 0,
            ascii_printable: 0,
            adjacent_equal_pairs: total - u64::try_from(full_count)?,
            distinct_adjacent_pairs: 1,
        }
    );

    // A sample's own size is checked before its effect on the total
    samples.push(&oversized);
    assert_eq!(
        measure_bytes(&samples),
        Err(MeasurementError::SampleTooLarge {
            length: MAX_SAMPLE_BYTES + 1,
            maximum: MAX_SAMPLE_BYTES,
        })
    );

    // An earlier total-limit error wins over a later oversized sample
    samples.pop();
    samples.push(b"A");
    samples.push(&oversized);
    assert_eq!(
        measure_bytes(&samples),
        Err(MeasurementError::TotalBytesExceeded {
            length: MAX_MEASURED_BYTES + 1,
            maximum: MAX_MEASURED_BYTES,
        })
    );
    Ok(())
}
