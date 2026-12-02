use super::{case_for_frames, reconstruct, trace_sendto, udp_frame};
use l2_workbench::endpoint::{TraceMatchStatus, correlate_trace_with_capture};
use std::error::Error;

#[test]
fn trace_match_differential() -> Result<(), Box<dyn Error>> {
    for haystack_length in 1..=7 {
        for haystack_bits in 0..1_usize << haystack_length {
            let haystack = binary_bytes(haystack_bits, haystack_length);
            let frame = udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, &haystack)?;
            let frames = [frame];
            let (case, source) = case_for_frames("differential.pcap", &frames, 1)?;
            let reconstruction = reconstruct(&frames, &source)?;

            for needle_length in 1..=5 {
                for needle_bits in 0..1_usize << needle_length {
                    let needle = binary_bytes(needle_bits, needle_length);
                    let trace = trace_sendto("192.0.2.10:40000->198.51.100.20:53", &needle)?;
                    let correlations =
                        correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
                    let result = correlations.first().ok_or("correlation missing")?;
                    let count = u64::try_from(
                        haystack
                            .windows(needle.len())
                            .filter(|window| *window == needle)
                            .count(),
                    )?;
                    let status = match count {
                        0 => TraceMatchStatus::BytesNotObserved,
                        1 => TraceMatchStatus::ExactUniqueMatch,
                        _ => TraceMatchStatus::Ambiguous,
                    };
                    assert_eq!(
                        result.candidate_count, count,
                        "haystack={haystack:?} needle={needle:?}"
                    );
                    assert_eq!(
                        result.status, status,
                        "haystack={haystack:?} needle={needle:?}"
                    );
                }
            }
        }
    }
    Ok(())
}

fn binary_bytes(bits: usize, length: usize) -> Vec<u8> {
    (0..length)
        .map(|offset| {
            if bits & (1 << offset) == 0 {
                b'A'
            } else {
                b'B'
            }
        })
        .collect()
}
