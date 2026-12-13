#[path = "reconstruction/cooked_network.rs"]
mod cooked_network;
#[path = "reconstruction/handshake.rs"]
mod handshake;
#[path = "reconstruction/limits.rs"]
mod limits;
#[path = "reconstruction/review.rs"]
mod review;
#[path = "reconstruction/runs.rs"]
mod runs;
#[path = "reconstruction/selected.rs"]
mod selected;
#[path = "reconstruction/sessions.rs"]
mod sessions;
#[path = "reconstruction/support.rs"]
mod support;
#[path = "reconstruction/truncated.rs"]
mod truncated;
#[path = "reconstruction/workflow.rs"]
mod workflow;

use l2_capture::CapturedFrame;
use l2_workbench::reconstruction::{
    Coverage, InputSelection, Limits, ReconstructionReport, Reconstructor, Stream,
};
use std::error::Error;
use support::{fragment, frame, tcp};

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(crate) fn with_ack(pkt: &CapturedFrame, value: u32) -> TestResult<CapturedFrame> {
    let mut bytes = pkt.bytes().to_vec();
    bytes
        .get_mut(42..46)
        .ok_or("missing acknowledgement field")?
        .copy_from_slice(&value.to_be_bytes());
    Ok(CapturedFrame::new(bytes, pkt.metadata().clone())?)
}

pub(crate) fn truncated_frame(pkt: &CapturedFrame, missing: usize) -> TestResult<CapturedFrame> {
    let mut bytes = pkt.bytes().to_vec();
    bytes.truncate(bytes.len().checked_sub(missing).ok_or("invalid snaplen")?);
    Ok(CapturedFrame::new(bytes, pkt.metadata().clone())?)
}

pub(crate) fn udp_frag_hdr() -> TestResult<CapturedFrame> {
    fragment(0x2000, &[0x9c, 0x40, 0x23, 0x45, 0, 14, 0, 0])
}

pub(crate) fn first_stream(report: &ReconstructionReport) -> TestResult<&Stream> {
    report
        .sessions
        .first()
        .and_then(|s| s.directions.first())
        .ok_or_else(|| "missing stream".into())
}

pub(crate) fn first_coverage(report: &ReconstructionReport) -> TestResult<&Coverage> {
    first_stream(report)?
        .coverage
        .as_ref()
        .ok_or_else(|| "missing coverage".into())
}

pub(crate) fn run_frames(
    limits: Option<Limits>,
    frames: &[CapturedFrame],
) -> TestResult<ReconstructionReport> {
    let mut engine = match limits {
        Some(lim) => Reconstructor::with_limits(lim)?,
        None => Reconstructor::new(),
    };
    for (idx, pkt) in frames.iter().enumerate() {
        engine.observe(u32::try_from(idx + 1)?, pkt)?;
    }
    Ok(engine.finish()?)
}

pub(crate) fn run_tcp_with(
    limits: Option<Limits>,
    segs: &[(bool, u32, u8, &[u8])],
) -> TestResult<ReconstructionReport> {
    let mut frames = Vec::with_capacity(segs.len());
    for &(rev, seq, flags, payload) in segs {
        frames.push(tcp(rev, seq, flags, payload)?);
    }
    run_frames(limits, &frames)
}

#[test]
fn reordered_tcp_reconstructs_stream() -> TestResult {
    let report = run_tcp_with(
        None,
        &[
            (false, 100, 0x02, b""),
            (false, 104, 0x10, b"def"),
            (false, 101, 0x10, b"abc"),
            (false, 107, 0x11, b""),
        ],
    )?;
    assert_eq!(
        report
            .sessions
            .first()
            .and_then(|s| s.initiator.as_ref())
            .map(|e| e.port),
        Some(40000)
    );
    let stream = first_stream(&report)?;
    assert!(stream.start_known && stream.end_observed);
    assert_eq!(
        stream.runs().first().map(|r| r.bytes),
        Some(b"abcdef".as_slice())
    );
    assert!(stream.coverage.as_ref().is_some_and(Coverage::unique));
    Ok(())
}

#[test]
fn bare_acknowledgements_not_payload_coverage() -> TestResult {
    let report = run_tcp_with(
        None,
        &[
            (false, 100, 2, b""),
            (false, 101, 0x10, b"abc"),
            (false, 10000, 0x10, b""),
        ],
    )?;
    assert_eq!(first_coverage(&report)?.length, 3);
    Ok(())
}

#[test]
fn sequence_limit_reports_omission() -> TestResult {
    let lim = Limits {
        range_bytes: 4,
        ..Limits::default()
    };
    let report = run_tcp_with(
        Some(lim),
        &[(false, 100, 2, b""), (false, 101, 0x10, b"abcde")],
    )?;
    let stream = first_stream(&report)?;
    assert!(
        !report.complete
            && report.omitted_ranges == 1
            && stream.coverage.is_none()
            && stream.sequence_ambiguous
    );
    Ok(())
}

#[test]
fn reconstruction_rejects_gapped_records() -> TestResult {
    let mut engine = Reconstructor::new();
    let packet = tcp(false, 100, 2, b"")?;
    assert!(engine.observe(0, &packet).is_err());
    engine.observe(1, &packet)?;
    assert!(engine.observe(3, &packet).is_err());
    engine.observe(2, &packet)?;
    let report = engine.finish()?;
    assert_eq!(
        (report.frames, report.input_selection),
        (2, Some(InputSelection::ConsecutiveRecords))
    );
    Ok(())
}

#[test]
fn tcp_conflicts_separate_artifacts() -> TestResult {
    let report = run_tcp_with(
        None,
        &[
            (false, 100, 0x02, b""),
            (false, 101, 0x10, b"abc"),
            (false, 102, 0x10, b"X"),
            (false, 106, 0x11, b"f"),
        ],
    )?;
    let stream = first_stream(&report)?;
    let cov = stream.coverage.as_ref().ok_or("missing coverage")?;
    assert_eq!(
        (
            cov.conflicting_bytes,
            cov.missing_bytes,
            stream.runs().len(),
            cov.unique()
        ),
        (1, 2, 3, false)
    );
    Ok(())
}

#[test]
fn tuple_reuse_preserves_generation_ambiguity() -> TestResult {
    let report = run_tcp_with(
        None,
        &[
            (false, 100, 0x02, b""),
            (false, 101, 0x11, b"old"),
            (false, 900, 0x02, b""),
            (false, 901, 0x10, b"new"),
        ],
    )?;
    assert_eq!(report.sessions.len(), 2);
    assert!(report.sessions.iter().all(|s| s.generation_ambiguous));
    Ok(())
}

#[test]
fn fragment_origins() -> TestResult {
    let tail = fragment(1, b"abcdefgh")?;
    let report = run_frames(None, &[tail.clone(), udp_frag_hdr()?, tail])?;
    let dg = report.datagrams.first().ok_or("missing datagram")?;
    let cov = dg.coverage.as_ref().ok_or("missing coverage")?;
    let span = cov.spans.first().ok_or("missing coverage span")?;
    assert!(dg.complete && cov.spans.len() == 1 && span.offset == 0);
    assert_eq!(
        span.bytes.as_deref(),
        Some(
            &[
                0x9c, 0x40, 0x23, 0x45, 0, 14, 0, 0, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h'
            ][..]
        )
    );
    let msg = report.udp.first().ok_or("missing recovered UDP")?;
    assert_eq!(
        (msg.bytes.as_slice(), msg.trailing_bytes.as_slice()),
        (b"abcdef".as_slice(), b"gh".as_slice())
    );
    assert_eq!(
        msg.origins
            .iter()
            .map(|o| (o.packet, o.frame_offset, o.length))
            .collect::<Vec<_>>(),
        [(1, 34, 6), (3, 34, 6)]
    );
    assert_eq!(
        msg.trailing_origins
            .iter()
            .map(|o| (o.packet, o.frame_offset, o.length))
            .collect::<Vec<_>>(),
        [(1, 40, 2), (3, 40, 2)]
    );
    Ok(())
}

#[test]
fn fragment_overlap_prevents_transport_recovery() -> TestResult {
    let report = run_frames(
        None,
        &[
            udp_frag_hdr()?,
            fragment(1, b"abcdef")?,
            fragment(1, b"Xbcdef")?,
        ],
    )?;
    assert!(!report.datagrams.first().is_some_and(|item| item.complete) && report.udp.is_empty());
    Ok(())
}

#[test]
fn scope_quota_prevents_unobserved_joins() -> TestResult {
    let lim = Limits {
        frames: 2,
        ..Limits::default()
    };
    let report = run_frames(
        Some(lim),
        &[
            frame(0, &tcp(false, 100, 0x02, b"")?)?,
            frame(1, &tcp(false, 101, 0x10, b"abc")?)?,
            tcp(false, 104, 0x11, b"")?,
        ],
    )?;
    assert_eq!(
        (
            report.sessions.len(),
            report.omitted_frames,
            report.complete
        ),
        (2, 1, false)
    );
    Ok(())
}

#[test]
fn repeated_syn_candidate_episode() -> TestResult {
    let syn = (false, 100, 2, b"".as_slice());
    let report = run_tcp_with(None, &[syn, syn, syn, syn, (false, 101, 0x10, b"abc")])?;
    assert_eq!(report.sessions.len(), 1);
    assert!(
        !report
            .sessions
            .first()
            .is_some_and(|s| s.generation_ambiguous)
    );
    Ok(())
}
