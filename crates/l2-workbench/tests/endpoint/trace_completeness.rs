use super::{
    capture_source_id, case_for_frames, check_tcp, check_udp, client_tcp, frames_case, ipv4_frame,
    raw_frame,
    support::{
        ALT_CLIENT_IP, ALT_SERVER_IP, ALT_UDP_FLOW, CLIENT_IP, SERVER_IP, TestResult,
        strace_sendto_line,
    },
    synthetic_capture, synthetic_tcp_frames, udp_frame,
};
use l2_capture::CapturedFrame;
use l2_workbench::{
    endpoint::{TraceMatchStatus as S, correlate_trace_with_capture, parse_strace},
    evidence::Case,
    reconstruction::{InputSelection, Limits, ReconstructionReport, Reconstructor},
    sha256,
};

#[test]
fn selection_and_case_incompleteness_unresolved() -> TestResult {
    let (mut case, baseline) = synthetic_capture(false)?;
    let src = capture_source_id(&case)?.to_owned();
    let frames = synthetic_tcp_frames(false)?;
    let count = u64::try_from(frames.len())?;

    // Baseline proves complete full-source reconstruction matches and proves absence
    check_tcp(
        &baseline,
        &case,
        Some(&src),
        b"HELLO",
        S::ExactUniqueMatch,
        1,
    )?;
    check_udp(
        &baseline,
        &case,
        Some(&src),
        ALT_UDP_FLOW,
        b"WORLD",
        S::NoMatchingFlow,
        0,
    )?;

    case.mark_incomplete("capture loss was reported")?;
    assert_incomplete_results(&case, &baseline, 4)?;

    let (case, _) = synthetic_capture(false)?;
    for skip_third in [true, false] {
        let mut rec = Reconstructor::new();
        for (idx, frame) in frames.iter().enumerate() {
            let pkt = u32::try_from(idx + 1)?;
            if !skip_third || pkt != 3 {
                rec.observe_selected(pkt, frame)?;
            }
        }
        let rep = rec.finish_for_source(&src, count)?;
        assert!(rep.complete && rep.input_selection == Some(InputSelection::SelectedRecords));
        if !skip_third {
            assert_eq!((rep.frames, rep.source_records), (count, Some(count)));
        }
        assert_incomplete_results(&case, &rep, 4)?;
    }

    let (case, src) = case_for_frames("suffix.pcap", &frames, 2)?;
    let mut rec = Reconstructor::with_limits_at(Limits::default(), 2)?;
    for (idx, frame) in frames.iter().enumerate() {
        rec.observe(u32::try_from(idx + 2)?, frame)?;
    }
    let rep = rec.finish_for_source(&src, count.checked_add(1).ok_or("count overflow")?)?;
    assert!(rep.complete && rep.input_selection == Some(InputSelection::ConsecutiveRecords));
    assert_incomplete_results(&case, &rep, 5)
}

#[test]
fn suffix_and_empty_source_absence_bounds() -> TestResult {
    let frames = synthetic_tcp_frames(false)?;
    let count = u64::try_from(frames.len())?;
    let (case, _) = synthetic_capture(false)?;
    let src = capture_source_id(&case)?;

    let mut rec = Reconstructor::new();
    for (idx, frame) in frames.iter().take(3).enumerate() {
        rec.observe(u32::try_from(idx + 1)?, frame)?;
    }
    let prefix_rec = rec.finish_for_source(src, count)?;
    assert!(prefix_rec.complete);
    check_tcp(
        &prefix_rec,
        &case,
        Some(src),
        b"HELLO",
        S::CaptureIncomplete,
        0,
    )?;

    let empty_rec = Reconstructor::new().finish_for_source(src, count)?;
    check_udp(
        &empty_rec,
        &case,
        Some(src),
        ALT_UDP_FLOW,
        b"WORLD",
        S::CaptureIncomplete,
        0,
    )?;

    let short = frames.get(..3).ok_or("missing prefix")?;
    let (short_case, short_src) = case_for_frames("prefix.pcap", short, 1)?;
    let mut rec = Reconstructor::new();
    for (idx, frame) in short.iter().enumerate() {
        rec.observe(u32::try_from(idx + 1)?, frame)?;
    }
    let short_rec = rec.finish_for_source(&short_src, 4)?;
    check_tcp(
        &short_rec,
        &short_case,
        Some(&short_src),
        b"HELLO",
        S::CaptureIncomplete,
        0,
    )?;

    let mut empty_case = Case::new();
    let empty_src = empty_case.add_source("empty.pcap", "capture", 0, &sha256(&[]), None)?;
    let bound = Reconstructor::new().finish_for_source(&empty_src, 0)?;
    assert!(bound.complete && bound.input_selection.is_none() && bound.source_records == Some(0));
    check_udp(
        &bound,
        &empty_case,
        Some(&empty_src),
        ALT_UDP_FLOW,
        b"WORLD",
        S::NoMatchingFlow,
        0,
    )?;

    let unbound = check_udp(
        &bound,
        &Case::new(),
        Some(&empty_src),
        ALT_UDP_FLOW,
        b"WORLD",
        S::CaptureProvenanceUnavailable,
        0,
    )?;
    let msg = "The requested capture source is not bound to both the reconstruction and case";
    assert_eq!(unbound.explanation, msg);

    let (case, mut rec) = synthetic_capture(false)?;
    rec.complete = false;
    check_tcp(
        &rec,
        &case,
        Some(capture_source_id(&case)?),
        b"NO",
        S::CaptureIncomplete,
        0,
    )?;
    Ok(())
}

#[test]
fn packet_gap_and_fragment_incompleteness_unresolved() -> TestResult {
    let base = synthetic_tcp_frames(false)?;
    let last = base.last().ok_or("missing TCP payload")?;

    // 1. Truncated unsupported packet
    let mut frames = base.clone();
    let trunc = last.bytes().get(..35).ok_or("prefix missing")?.to_vec();
    frames.push(CapturedFrame::new(trunc, last.metadata().clone())?);
    let (case, rec, _) = frames_case("unsupported.pcap", &frames, 1)?;
    assert!(rec.complete && rec.unsupported_frames == 1);
    assert_incomplete_results(&case, &rec, 4)?;

    // 2. TCP sequence gap
    let mut frames = base.clone();
    frames.push(client_tcp(111, 0x18, b"X")?);
    let (case, rec, _) = frames_case("gap.pcap", &frames, 1)?;
    let has_gap = rec
        .sessions
        .iter()
        .flat_map(|s| &s.directions)
        .filter_map(|d| d.coverage.as_ref())
        .any(|c| c.missing_bytes == 5);
    assert!(rec.complete && has_gap);
    assert_incomplete_results(&case, &rec, 4)?;

    // 3. Incomplete nonfinal IP fragment (payload length divisible by eight)
    let mut frames = base.clone();
    let mut frag = last
        .bytes()
        .get(..58)
        .ok_or("frag prefix missing")?
        .to_vec();
    frag.get_mut(16..18)
        .ok_or("IP len")?
        .copy_from_slice(&44_u16.to_be_bytes());
    frag.get_mut(20..22)
        .ok_or("IP flags")?
        .copy_from_slice(&0x2000_u16.to_be_bytes());
    frames.push(CapturedFrame::new(frag, last.metadata().clone())?);
    let (case, rec, _) = frames_case("fragment.pcap", &frames, 1)?;
    assert!(rec.complete && rec.datagrams.iter().any(|d| !d.complete));
    assert_incomplete_results(&case, &rec, 4)?;

    // 4. Complete UDP fragments with ambiguous identity
    let mut frames = base;
    frames.extend(complete_udp_fragments()?);
    let (case, rec, _) = frames_case("fragment-identity.pcap", &frames, 1)?;
    let dg = rec.datagrams.first().ok_or("missing fragment candidate")?;
    assert!(dg.complete && dg.identity_ambiguous);
    assert_incomplete_results(&case, &rec, 4)?;

    // 5. Opaque MPLS encapsulation blocks absence
    let inner = client_tcp(100, 0x18, b"HELLO")?;
    let mut mpls = inner.bytes().get(..12).ok_or("eth missing")?.to_vec();
    mpls.extend_from_slice(&[0x88, 0x47, 0, 0, 1, 64]);
    mpls.extend_from_slice(inner.bytes().get(14..).ok_or("inner IP missing")?);
    let (case, rec, src) = frames_case("mpls.pcap", &[raw_frame(mpls)?], 1)?;
    assert_eq!(rec.unsupported_frames, 1);
    check_tcp(&rec, &case, Some(&src), b"HELLO", S::CaptureIncomplete, 0)?;
    Ok(())
}

#[test]
fn fragment_match_index() -> TestResult {
    let mut frames: Vec<_> = (0_u16..128)
        .map(|o| udp_frame(CLIENT_IP, SERVER_IP, 41_000 + o, 53, b"filler"))
        .collect::<Result<_, _>>()?;
    frames.extend(complete_udp_fragments()?);
    let (case, rec, src) = frames_case("fragment-index.pcap", &frames, 1)?;
    let mut needles = vec![b"abcdefgh".as_slice()];
    needles.extend(
        (0..8)
            .flat_map(|s| (s + 1..=8).filter_map(move |e| b"abcdefgh".get(s..e)))
            .filter(|n| *n != b"abcdefgh")
            .take(31),
    );
    let ep = "203.0.113.10:40000->203.0.113.20:53";
    let buf = needles.iter().fold(Vec::new(), |mut b, n| {
        b.extend_from_slice(&strace_sendto_line(ep, n));
        b
    });
    let trace = parse_strace(&buf)?;
    let mut unindexed_trace = trace.clone();
    unindexed_trace.events.truncate(1);
    let unindexed = correlate_trace_with_capture(&unindexed_trace, &rec, &case, Some(&src));
    let indexed = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    let first = indexed.first().ok_or("fragment correlation missing")?;
    assert_eq!((trace.events.len(), unindexed.first()), (32, Some(first)));
    assert_eq!((first.status, first.candidate_count), (S::Ambiguous, 1));
    assert_eq!(first.captured_ranges, []);
    Ok(())
}

fn complete_udp_fragments() -> TestResult<[CapturedFrame; 2]> {
    let hdr = [0x9c, 0x40, 0, 53, 0, 16, 0, 0];
    Ok([
        ipv4_frame(ALT_CLIENT_IP, ALT_SERVER_IP, 17, 0x2000, &hdr)?,
        ipv4_frame(ALT_CLIENT_IP, ALT_SERVER_IP, 17, 1, b"abcdefgh")?,
    ])
}

fn assert_incomplete_results(case: &Case, rec: &ReconstructionReport, pkt: u32) -> TestResult {
    let src = capture_source_id(case)?;
    let res = check_tcp(rec, case, Some(src), b"HELLO", S::CaptureIncomplete, 1)?;
    assert_eq!(
        res.captured_ranges.first().map(|r| r.packet),
        Some(u64::from(pkt))
    );
    check_udp(
        rec,
        case,
        Some(src),
        ALT_UDP_FLOW,
        b"WORLD",
        S::CaptureIncomplete,
        0,
    )?;
    Ok(())
}
