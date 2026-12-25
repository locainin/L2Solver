mod cooked_network;
mod handshake;
mod limits;
mod review;
mod runs;
mod selected;
mod sessions;
pub mod support;
mod truncated;
mod workflow;

use l2_capture::CapturedFrame;
use l2_workbench::reconstruction::{
    Coverage, InputSelection, Limits, ReconstructionReport, Reconstructor, Stream,
};
use support::{fragment, frame, tcp};

pub use crate::support::TestResult;
pub fn with_ack(pkt: &CapturedFrame, value: u32) -> TestResult<CapturedFrame> {
    let mut bytes = pkt.bytes().to_vec();
    bytes
        .get_mut(42..46)
        .ok_or("missing acknowledgement field")?
        .copy_from_slice(&value.to_be_bytes());
    Ok(CapturedFrame::new(bytes, pkt.metadata().clone())?)
}

pub fn truncated_frame(pkt: &CapturedFrame, missing: usize) -> TestResult<CapturedFrame> {
    let mut bytes = pkt.bytes().to_vec();
    bytes.truncate(bytes.len().checked_sub(missing).ok_or("invalid snaplen")?);
    Ok(CapturedFrame::new(bytes, pkt.metadata().clone())?)
}

pub fn udp_frag_hdr() -> TestResult<CapturedFrame> {
    fragment(0x2000, &[0x9c, 0x40, 0x23, 0x45, 0, 14, 0, 0])
}

pub fn first_stream(report: &ReconstructionReport) -> TestResult<&Stream> {
    report
        .sessions
        .first()
        .and_then(|s| s.directions.first())
        .ok_or_else(|| "missing stream".into())
}

pub fn first_coverage(report: &ReconstructionReport) -> TestResult<&Coverage> {
    first_stream(report)?
        .coverage
        .as_ref()
        .ok_or_else(|| "missing coverage".into())
}

pub fn run_frames(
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

pub fn run_tcp_with(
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
fn tcp_reordering_acknowledgements_conflicts_and_limits() -> TestResult {
    // Reordered segments reconstruct one unique stream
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

    // Bare ACKs do not expand payload coverage
    let ack_rep = run_tcp_with(
        None,
        &[
            (false, 100, 2, b""),
            (false, 101, 0x10, b"abc"),
            (false, 10000, 0x10, b""),
        ],
    )?;
    assert_eq!(first_coverage(&ack_rep)?.length, 3);

    // Sequence limit reports omission and ambiguity
    let lim_rep = run_tcp_with(
        Some(Limits {
            range_bytes: 4,
            ..Limits::default()
        }),
        &[(false, 100, 2, b""), (false, 101, 0x10, b"abcde")],
    )?;
    let stream = first_stream(&lim_rep)?;
    assert!(
        !lim_rep.complete
            && lim_rep.omitted_ranges == 1
            && stream.coverage.is_none()
            && stream.sequence_ambiguous
    );

    // Non-consecutive record numbers are rejected
    let mut engine = Reconstructor::new();
    let packet = tcp(false, 100, 2, b"")?;
    assert!(engine.observe(0, &packet).is_err());
    engine.observe(1, &packet)?;
    assert!(engine.observe(3, &packet).is_err());
    engine.observe(2, &packet)?;
    let consecutive = engine.finish()?;
    assert_eq!(
        (consecutive.frames, consecutive.input_selection),
        (2, Some(InputSelection::ConsecutiveRecords))
    );

    // Conflicting overlap splits stream runs and marks coverage non-unique
    let conflict_rep = run_tcp_with(
        None,
        &[
            (false, 100, 0x02, b""),
            (false, 101, 0x10, b"abc"),
            (false, 102, 0x10, b"X"),
            (false, 106, 0x11, b"f"),
        ],
    )?;
    let stream = first_stream(&conflict_rep)?;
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
fn tcp_tuple_reuse_repeated_syn_and_scope_quota() -> TestResult {
    let reuse = run_tcp_with(
        None,
        &[
            (false, 100, 0x02, b""),
            (false, 101, 0x11, b"old"),
            (false, 900, 0x02, b""),
            (false, 901, 0x10, b"new"),
        ],
    )?;
    assert_eq!(reuse.sessions.len(), 2);
    assert!(reuse.sessions.iter().all(|s| s.generation_ambiguous));

    let syn = (false, 100, 2, b"".as_slice());
    let repeated = run_tcp_with(None, &[syn, syn, syn, syn, (false, 101, 0x10, b"abc")])?;
    assert_eq!(repeated.sessions.len(), 1);
    assert!(
        !repeated
            .sessions
            .first()
            .is_some_and(|s| s.generation_ambiguous)
    );

    let quota = run_frames(
        Some(Limits {
            frames: 2,
            ..Limits::default()
        }),
        &[
            frame(0, &tcp(false, 100, 0x02, b"")?)?,
            frame(1, &tcp(false, 101, 0x10, b"abc")?)?,
            tcp(false, 104, 0x11, b"")?,
        ],
    )?;
    assert_eq!(
        (quota.sessions.len(), quota.omitted_frames, quota.complete),
        (2, 1, false)
    );
    Ok(())
}

#[test]
fn fragment_origins_and_conflicting_overlap() -> TestResult {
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

    let overlap = run_frames(
        None,
        &[
            udp_frag_hdr()?,
            fragment(1, b"abcdef")?,
            fragment(1, b"Xbcdef")?,
        ],
    )?;
    assert!(!overlap.datagrams.first().is_some_and(|i| i.complete) && overlap.udp.is_empty());
    Ok(())
}
