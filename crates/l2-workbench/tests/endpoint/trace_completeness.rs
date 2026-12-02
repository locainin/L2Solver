use super::{
    capture_source_id, case_for_frames, reconstruct, support::strace_sendto_line,
    synthetic_capture, synthetic_tcp_frames, tcp_frame, trace_sendto, udp_frame,
};
use l2_capture::{CaptureMetadata, CapturedFrame, InterfaceId};
use l2_workbench::{
    endpoint::{TraceMatchStatus, correlate_trace_with_capture, parse_strace},
    evidence::Case,
    reconstruction::{InputSelection, Limits, ReconstructionReport, Reconstructor},
    sha256,
};
use std::error::Error;

#[test]
fn incomplete_case_match_unresolved() -> Result<(), Box<dyn Error>> {
    let (mut case, reconstruction) = synthetic_capture(false)?;
    case.mark_incomplete("capture loss was reported")?;
    assert_incomplete_results(&case, &reconstruction, 4)
}

#[test]
fn selected_records_match_unresolved() -> Result<(), Box<dyn Error>> {
    let (case, _) = synthetic_capture(false)?;
    let source = capture_source_id(&case)?;
    let frames = synthetic_tcp_frames(false)?;
    let mut reconstructor = Reconstructor::new();
    for (index, frame) in frames.iter().enumerate() {
        let packet = u32::try_from(index + 1)?;
        if packet != 3 {
            reconstructor.observe_selected(packet, frame)?;
        }
    }
    let reconstruction = reconstructor.finish_for_source(source, u64::try_from(frames.len())?)?;
    assert!(reconstruction.complete);
    assert_eq!(
        reconstruction.input_selection,
        Some(InputSelection::SelectedRecords)
    );
    assert_incomplete_results(&case, &reconstruction, 4)
}

#[test]
fn full_selection_match_unresolved() -> Result<(), Box<dyn Error>> {
    let (case, baseline) = synthetic_capture(false)?;
    let source = capture_source_id(&case)?;
    let frames = synthetic_tcp_frames(false)?;
    let trace = parse_strace(
        b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x48\\x45\\x4c\\x4c\\x4f\", 5) = 5\n",
    )?;
    let baseline_result = correlate_trace_with_capture(&trace, &baseline, &case, Some(source));
    assert_eq!(
        baseline_result.first().map(|result| result.status),
        Some(TraceMatchStatus::ExactUniqueMatch)
    );
    let missing = trace_sendto("203.0.113.10:41000->203.0.113.20:53", b"WORLD")?;
    let baseline_missing = correlate_trace_with_capture(&missing, &baseline, &case, Some(source));
    assert_eq!(
        baseline_missing.first().map(|result| result.status),
        Some(TraceMatchStatus::NoMatchingFlow)
    );

    let mut reconstructor = Reconstructor::new();
    for (index, frame) in frames.iter().enumerate() {
        reconstructor.observe_selected(u32::try_from(index + 1)?, frame)?;
    }
    let count = u64::try_from(frames.len())?;
    let reconstruction = reconstructor.finish_for_source(source, count)?;
    assert!(reconstruction.complete);
    assert_eq!(reconstruction.frames, count);
    assert_eq!(reconstruction.source_records, Some(count));
    assert_eq!(
        reconstruction.input_selection,
        Some(InputSelection::SelectedRecords)
    );
    assert_incomplete_results(&case, &reconstruction, 4)
}

#[test]
fn consecutive_suffix_match_unresolved() -> Result<(), Box<dyn Error>> {
    let frames = synthetic_tcp_frames(false)?;
    let (case, source) = case_for_frames("suffix.pcap", &frames, 2)?;
    let mut reconstructor = Reconstructor::with_limits_at(Limits::default(), 2)?;
    for (index, frame) in frames.iter().enumerate() {
        let packet = u32::try_from(index + 2)?;
        reconstructor.observe(packet, frame)?;
    }
    let source_records = u64::try_from(frames.len())?
        .checked_add(1)
        .ok_or("source record count overflow")?;
    let reconstruction = reconstructor.finish_for_source(&source, source_records)?;
    assert!(reconstruction.complete);
    assert_eq!(
        reconstruction.input_selection,
        Some(InputSelection::ConsecutiveRecords)
    );
    assert_incomplete_results(&case, &reconstruction, 5)
}

#[test]
fn unprocessed_case_suffix_blocks_absence() -> Result<(), Box<dyn Error>> {
    let (case, _) = synthetic_capture(false)?;
    let source = capture_source_id(&case)?;
    let frames = synthetic_tcp_frames(false)?;
    let mut reconstructor = Reconstructor::new();
    for (index, frame) in frames.iter().take(3).enumerate() {
        reconstructor.observe(u32::try_from(index + 1)?, frame)?;
    }
    let reconstruction = reconstructor.finish_for_source(source, u64::try_from(frames.len())?)?;
    assert!(reconstruction.complete);

    let trace = parse_strace(
        b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x48\\x45\\x4c\\x4c\\x4f\", 5) = 5\n",
    )?;
    let result = correlate_trace_with_capture(
        &trace,
        &reconstruction,
        &case,
        Some(capture_source_id(&case)?),
    );
    assert_eq!(
        result.first().map(|item| item.status),
        Some(TraceMatchStatus::CaptureIncomplete)
    );
    Ok(())
}

#[test]
fn missing_source_suffix_blocks_absence() -> Result<(), Box<dyn Error>> {
    let mut frames = synthetic_tcp_frames(false)?;
    frames.truncate(3);
    let (case, source) = case_for_frames("prefix.pcap", &frames, 1)?;
    let mut reconstructor = Reconstructor::new();
    for (index, frame) in frames.iter().enumerate() {
        reconstructor.observe(u32::try_from(index + 1)?, frame)?;
    }
    let reconstruction = reconstructor.finish_for_source(&source, 4)?;
    let trace = parse_strace(
        b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x48\\x45\\x4c\\x4c\\x4f\", 5) = 5\n",
    )?;
    let result = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    assert_eq!(
        result.first().map(|item| item.status),
        Some(TraceMatchStatus::CaptureIncomplete)
    );
    Ok(())
}

#[test]
fn empty_reconstruction_blocks_absence() -> Result<(), Box<dyn Error>> {
    let (case, _) = synthetic_capture(false)?;
    let reconstruction = Reconstructor::new().finish_for_source(
        capture_source_id(&case)?,
        u64::try_from(synthetic_tcp_frames(false)?.len())?,
    )?;
    let missing = trace_sendto("203.0.113.10:41000->203.0.113.20:53", b"WORLD")?;
    let result = correlate_trace_with_capture(
        &missing,
        &reconstruction,
        &case,
        Some(capture_source_id(&case)?),
    );
    assert_eq!(
        result.first().map(|item| item.status),
        Some(TraceMatchStatus::CaptureIncomplete)
    );
    Ok(())
}

#[test]
fn bound_empty_source_allows_absence() -> Result<(), Box<dyn Error>> {
    let mut case = Case::new();
    let source = case.add_source("empty.pcap", "capture", 0, &sha256(&[]), None)?;
    let reconstruction = Reconstructor::new().finish_for_source(&source, 0)?;
    assert!(reconstruction.complete);
    assert_eq!(reconstruction.input_selection, None);
    assert_eq!(reconstruction.source_records, Some(0));
    let missing = trace_sendto("203.0.113.10:41000->203.0.113.20:53", b"WORLD")?;
    let result = correlate_trace_with_capture(&missing, &reconstruction, &case, Some(&source));
    assert_eq!(
        result.first().map(|item| item.status),
        Some(TraceMatchStatus::NoMatchingFlow)
    );
    Ok(())
}

#[test]
fn bound_empty_source_requires_case() -> Result<(), Box<dyn Error>> {
    let mut bound_case = Case::new();
    let source = bound_case.add_source("empty.pcap", "capture", 0, &sha256(&[]), None)?;
    let reconstruction = Reconstructor::new().finish_for_source(&source, 0)?;
    let missing = trace_sendto("203.0.113.10:41000->203.0.113.20:53", b"WORLD")?;

    let results =
        correlate_trace_with_capture(&missing, &reconstruction, &Case::new(), Some(&source));
    let result = results.first().ok_or("correlation missing")?;
    assert_eq!(
        result.status,
        TraceMatchStatus::CaptureProvenanceUnavailable
    );
    assert_eq!(result.candidate_count, 0);
    assert_eq!(
        result.explanation,
        "The requested capture source is not bound to both the reconstruction and case"
    );
    Ok(())
}

#[test]
fn unsupported_packet_match_unresolved() -> Result<(), Box<dyn Error>> {
    let mut frames = synthetic_tcp_frames(false)?;
    let original = frames.last().ok_or("missing TCP payload")?;
    let prefix = original
        .bytes()
        .get(..35)
        .ok_or("missing TCP prefix")?
        .to_vec();
    frames.push(CapturedFrame::new(prefix, original.metadata().clone())?);
    let (case, source) = case_for_frames("unsupported.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    assert!(reconstruction.complete);
    assert_eq!(reconstruction.unsupported_frames, 1);
    assert_incomplete_results(&case, &reconstruction, 4)
}

#[test]
fn tcp_gap_match_unresolved() -> Result<(), Box<dyn Error>> {
    let mut frames = synthetic_tcp_frames(false)?;
    frames.push(tcp_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        40_000,
        443,
        111,
        0x18,
        b"X",
    )?);
    let (case, source) = case_for_frames("gap.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    assert!(reconstruction.complete);
    assert!(
        reconstruction
            .sessions
            .iter()
            .flat_map(|session| &session.directions)
            .filter_map(|stream| stream.coverage.as_ref())
            .any(|coverage| coverage.missing_bytes == 5)
    );
    assert_incomplete_results(&case, &reconstruction, 4)
}

#[test]
fn incomplete_fragment_match_unresolved() -> Result<(), Box<dyn Error>> {
    let mut frames = synthetic_tcp_frames(false)?;
    let original = frames.last().ok_or("missing TCP payload")?;
    let mut bytes = original.bytes().to_vec();
    // A nonfinal IP fragment must have a payload length divisible by eight
    bytes.truncate(58);
    bytes
        .get_mut(16..18)
        .ok_or("missing IP length")?
        .copy_from_slice(&44_u16.to_be_bytes());
    bytes
        .get_mut(20..22)
        .ok_or("missing IP flags")?
        .copy_from_slice(&0x2000_u16.to_be_bytes());
    frames.push(CapturedFrame::new(bytes, original.metadata().clone())?);
    let (case, source) = case_for_frames("fragment.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    assert!(reconstruction.complete);
    assert!(
        reconstruction
            .datagrams
            .iter()
            .any(|datagram| !datagram.complete)
    );
    assert_incomplete_results(&case, &reconstruction, 4)
}

#[test]
fn ambiguous_fragment_id_match_unresolved() -> Result<(), Box<dyn Error>> {
    let mut frames = synthetic_tcp_frames(false)?;
    frames.extend(complete_udp_fragments()?);
    let (case, source) = case_for_frames("fragment-identity.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let datagram = reconstruction
        .datagrams
        .first()
        .ok_or("missing fragment candidate")?;
    assert!(datagram.complete);
    assert!(datagram.identity_ambiguous);
    assert_incomplete_results(&case, &reconstruction, 4)
}

#[test]
fn fragment_match_index() -> Result<(), Box<dyn Error>> {
    let mut frames = (0_u16..128)
        .map(|offset| {
            udp_frame(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                41_000 + offset,
                53,
                b"filler",
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    frames.extend(complete_udp_fragments()?);
    let (case, source) = case_for_frames("fragment-index.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let mut needles = vec![b"abcdefgh".to_vec()];
    for start in 0..8 {
        for end in start + 1..=8 {
            let needle = b"abcdefgh"
                .get(start..end)
                .ok_or("fragment needle missing")?;
            if needle != b"abcdefgh" {
                needles.push(needle.to_vec());
            }
            if needles.len() == 32 {
                break;
            }
        }
        if needles.len() == 32 {
            break;
        }
    }
    let trace_bytes = needles.iter().fold(Vec::new(), |mut bytes, needle| {
        bytes.extend_from_slice(&strace_sendto_line(
            "203.0.113.10:40000->203.0.113.20:53",
            needle,
        ));
        bytes
    });
    let trace = parse_strace(&trace_bytes)?;
    let mut unindexed_trace = trace.clone();
    unindexed_trace.events.truncate(1);
    let unindexed =
        correlate_trace_with_capture(&unindexed_trace, &reconstruction, &case, Some(&source));
    let indexed = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    let first = indexed.first().ok_or("fragment correlation missing")?;

    assert_eq!(trace.events.len(), 32);
    assert_eq!(unindexed.first(), Some(first));
    assert_eq!(first.status, TraceMatchStatus::Ambiguous);
    assert_eq!(first.candidate_count, 1);
    assert_eq!(first.captured_ranges, Vec::new());
    Ok(())
}

#[test]
fn opaque_link_blocks_absence() -> Result<(), Box<dyn Error>> {
    let inner = tcp_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        40_000,
        443,
        100,
        0x18,
        b"HELLO",
    )?;
    let inner_ip = inner.bytes().get(14..).ok_or("missing inner IP packet")?;
    let mut bytes = inner
        .bytes()
        .get(..12)
        .ok_or("missing Ethernet header")?
        .to_vec();
    bytes.extend_from_slice(&0x8847_u16.to_be_bytes());
    // Bottom-of-stack MPLS label followed by one complete inner IPv4 packet
    bytes.extend_from_slice(&[0, 0, 1, 64]);
    bytes.extend_from_slice(inner_ip);
    let captured_length = u32::try_from(bytes.len())?;
    let frame = CapturedFrame::new(
        bytes,
        CaptureMetadata::unknown(
            InterfaceId {
                section: 0,
                index: 0,
            },
            captured_length,
        ),
    )?;
    let frames = [frame];
    let (case, source) = case_for_frames("mpls.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    assert_eq!(reconstruction.unsupported_frames, 1);

    let trace = parse_strace(
        b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x48\\x45\\x4c\\x4c\\x4f\", 5) = 5\n",
    )?;
    let result = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    assert_eq!(
        result.first().map(|item| item.status),
        Some(TraceMatchStatus::CaptureIncomplete)
    );
    Ok(())
}

#[test]
fn incomplete_capture_missing_bytes_unknown() -> Result<(), Box<dyn Error>> {
    let (case, mut reconstruction) = synthetic_capture(false)?;
    reconstruction.complete = false;
    let trace = parse_strace(
        b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x4e\\x4f\", 2) = 2\n",
    )?;
    let result = correlate_trace_with_capture(
        &trace,
        &reconstruction,
        &case,
        Some(capture_source_id(&case)?),
    );
    assert_eq!(
        result.first().map(|item| item.status),
        Some(TraceMatchStatus::CaptureIncomplete)
    );
    Ok(())
}

fn complete_udp_fragments() -> Result<[CapturedFrame; 2], Box<dyn Error>> {
    fn fragment(flags: u16, body: &[u8]) -> Result<CapturedFrame, Box<dyn Error>> {
        let total_length = u16::try_from(20 + body.len())?;
        let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
        bytes.extend_from_slice(&total_length.to_be_bytes());
        bytes.extend_from_slice(&42_u16.to_be_bytes());
        bytes.extend_from_slice(&flags.to_be_bytes());
        bytes.extend_from_slice(&[64, 17, 0, 0]);
        bytes.extend_from_slice(&[203, 0, 113, 10, 203, 0, 113, 20]);
        bytes.extend_from_slice(body);
        let captured_length = u32::try_from(bytes.len())?;
        Ok(CapturedFrame::new(
            bytes,
            CaptureMetadata::unknown(
                InterfaceId {
                    section: 0,
                    index: 0,
                },
                captured_length,
            ),
        )?)
    }

    Ok([
        fragment(0x2000, &[0x9c, 0x40, 0, 53, 0, 16, 0, 0])?,
        fragment(1, b"abcdefgh")?,
    ])
}

fn assert_incomplete_results(
    case: &Case,
    reconstruction: &ReconstructionReport,
    expected_packet: u32,
) -> Result<(), Box<dyn Error>> {
    let source = capture_source_id(case)?;
    let trace = parse_strace(
        b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x48\\x45\\x4c\\x4c\\x4f\", 5) = 5\n",
    )?;
    let result = correlate_trace_with_capture(&trace, reconstruction, case, Some(source));
    let result = result.first().ok_or("missing trace correlation")?;
    assert_eq!(result.status, TraceMatchStatus::CaptureIncomplete);
    assert_eq!(result.candidate_count, 1);
    assert_eq!(
        result.captured_ranges.first().map(|range| range.packet),
        Some(u64::from(expected_packet))
    );

    let missing = trace_sendto("203.0.113.10:41000->203.0.113.20:53", b"WORLD")?;
    let result = correlate_trace_with_capture(&missing, reconstruction, case, Some(source));
    assert_eq!(
        result.first().map(|item| item.status),
        Some(TraceMatchStatus::CaptureIncomplete)
    );
    Ok(())
}
