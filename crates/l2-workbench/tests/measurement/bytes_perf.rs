use l2_workbench::measurement::{ByteProfile, MAX_SAMPLES, measure_bytes};
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    hint::black_box,
    time::Instant,
};

#[test]
fn histogram_boundaries() -> Result<(), Box<dyn Error>> {
    for (case, length) in [
        ("pre_histogram", 255),
        ("histogram_start", 256),
        ("post_histogram", 257),
    ] {
        let storage = benchmark_samples(case)?;
        let samples: Vec<_> = storage.iter().map(Vec::as_slice).collect();
        let expected = reference_profile(&samples)?;
        assert_eq!(expected.total_bytes, length, "case {case}");
        assert_eq!(measure_bytes(&samples)?, expected, "case {case}");
    }
    Ok(())
}

#[test]
#[ignore = "manual performance contract"]
fn byte_profile_perf() -> Result<(), Box<dyn Error>> {
    let case = std::env::var("L2_BYTE_BENCH_CASE").unwrap_or_else(|_| "small".to_owned());
    let iterations = std::env::var("L2_BYTE_BENCH_ITERS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(1);
    if iterations == 0 {
        return Err("benchmark requires at least one iteration".into());
    }

    let storage = benchmark_samples(&case)?;
    let samples: Vec<&[u8]> = storage.iter().map(Vec::as_slice).collect();
    let expected = reference_profile(&samples)?;
    if matches!(case.as_str(), "carrier" | "carrier_late") {
        assert_eq!(samples.len(), MAX_SAMPLES);
        let expected_bytes = if case == "carrier" {
            MAX_SAMPLES * 1_382
        } else {
            (MAX_SAMPLES - 256) * 1_382
        };
        assert_eq!(expected.total_bytes, expected_bytes);
    }
    assert_eq!(measure_bytes(&samples)?, expected);

    let started = Instant::now();
    for _ in 0..iterations {
        black_box(measure_bytes(black_box(&samples))?);
    }
    println!(
        "case={case} iterations={iterations} samples={} bytes={} profile_ns={}",
        samples.len(),
        expected.total_bytes,
        started.elapsed().as_nanos()
    );
    Ok(())
}

fn benchmark_samples(case: &str) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
    Ok(match case {
        "small" => vec![b"Aa0 \t".to_vec(), b"A\x0b~".to_vec(), vec![]],
        "small_limit" => vec![(u8::MIN..15).collect()],
        "medium_start" => vec![(u8::MIN..16).collect()],
        "medium" => vec![(u8::MIN..64).collect()],
        "pre_histogram" => vec![(u8::MIN..u8::MAX).collect()],
        "histogram_start" => vec![(u8::MIN..=u8::MAX).collect()],
        "post_histogram" => vec![(u8::MIN..=u8::MAX).chain([u8::MIN]).collect()],
        "carrier" => carrier_samples(),
        "carrier_late" => {
            let mut samples = vec![Vec::new(); 256];
            samples.extend(carrier_samples().into_iter().take(MAX_SAMPLES - 256));
            samples
        }
        _ => return Err(format!("unknown byte benchmark case: {case}").into()),
    })
}

fn carrier_samples() -> Vec<Vec<u8>> {
    // Fixed packet-like headers and varied binary payloads approximate a carrier capture
    const HEADER: &[u8] = b"\x02\x00\x00\x00\x00\x01\x02\x00\x00\x00\x00\x02\x08\x00\
        \x45\x00\x05\xdc\x00\x00\x40\x00\x40\x06\x00\x00\x0a\x00\x00\x01\
        \x0a\x00\x00\x02\x01\xbb\xc0\x00\x00\x00\x00\x01\x00\x00\x00\x01\
        \x50\x18\xff\xff\x00\x00\x00\x00";
    let mut state = 0x1d87_2b41_3a2e_965f_u64;
    let mut samples = Vec::with_capacity(MAX_SAMPLES);
    for index in 0..MAX_SAMPLES {
        let length = if index % 2 == 0 { 1_250 } else { 1_514 };
        let mut sample = HEADER.to_vec();
        for _ in HEADER.len()..length {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let [byte, ..] = state.to_be_bytes();
            sample.push(byte);
        }
        samples.push(sample);
    }
    samples
}

#[expect(
    clippy::manual_is_ascii_check,
    reason = "explicit ranges provide an independent classification oracle"
)]
fn reference_profile(samples: &[&[u8]]) -> Result<ByteProfile, Box<dyn Error>> {
    let bytes = || samples.iter().flat_map(|sample| sample.iter().copied());
    let pairs = || {
        samples
            .iter()
            .flat_map(|sample| sample.windows(2))
            .filter_map(|pair| match pair {
                [left, right] => Some((*left, *right)),
                _ => None,
            })
    };
    let count =
        |predicate: fn(u8) -> bool| bytes().filter(|byte| predicate(*byte)).map(|_| 1_u64).sum();
    let mut frequencies = BTreeMap::<u8, u64>::new();
    for byte in bytes() {
        *frequencies.entry(byte).or_default() += 1;
    }
    let distinct_pairs: BTreeSet<_> = pairs().collect();
    Ok(ByteProfile {
        sample_count: samples.len(),
        sample_lengths: samples.iter().map(|sample| sample.len()).collect(),
        total_bytes: samples.iter().map(|sample| sample.len()).sum(),
        byte_counts: (u8::MIN..=u8::MAX)
            .map(|byte| frequencies.get(&byte).copied().unwrap_or(0))
            .collect(),
        bit_ones: [1_u8, 2, 4, 8, 16, 32, 64, 128].map(|mask| {
            bytes()
                .filter(|byte| *byte & mask != 0)
                .map(|_| 1_u64)
                .sum()
        }),
        ascii_uppercase: count(|byte| (b'A'..=b'Z').contains(&byte)),
        ascii_lowercase: count(|byte| (b'a'..=b'z').contains(&byte)),
        ascii_digits: count(|byte| (b'0'..=b'9').contains(&byte)),
        ascii_whitespace: count(|byte| matches!(byte, b'\t' | b'\n' | 0x0c | b'\r' | b' ')),
        ascii_printable: count(|byte| (b' '..=b'~').contains(&byte)),
        adjacent_equal_pairs: pairs()
            .filter(|(left, right)| left == right)
            .map(|_| 1_u64)
            .sum(),
        distinct_adjacent_pairs: u64::try_from(distinct_pairs.len())?,
    })
}
