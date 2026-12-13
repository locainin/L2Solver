#[path = "../../../../tests/fixtures/truncated_tcp.rs"]
mod fixture;

use crate::{TestResult, first_stream, run_frames};
use l2_capture::CapturedFrame;

fn partial_tcp_header() -> TestResult<CapturedFrame> {
    let full = fixture::tcp(101, 0x18, b"payload", 0)?;
    Ok(CapturedFrame::new(
        full.bytes().get(..38).ok_or("missing TCP ports")?.to_vec(),
        full.metadata().clone(),
    )?)
}

#[test]
fn truncated_retransmit_conflict() -> TestResult {
    let payload = b"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc";
    let mut conflict = payload.to_vec();
    let body_offset = conflict.len() - 3;
    *conflict.get_mut(body_offset).ok_or("missing body")? = b'x';
    let report = run_frames(
        None,
        &[
            fixture::tcp(100, 2, b"", 0)?,
            fixture::tcp(101, 0x18, payload, 0)?,
            fixture::tcp(101, 0x18, &conflict, 8)?,
            fixture::tcp(101 + u32::try_from(payload.len())?, 0x11, b"", 0)?,
        ],
    )?;
    let stream = first_stream(&report)?;
    let cov = stream.coverage.as_ref().ok_or("missing coverage")?;
    assert_eq!(
        (cov.conflicting_bytes, cov.missing_bytes, report.complete),
        (1, 8, false)
    );
    assert!(cov.omitted_bytes >= 8);
    assert!(
        stream
            .origins
            .iter()
            .any(|o| o.packet == 3 && o.frame_offset == 54 && o.length == conflict.len())
    );
    Ok(())
}

#[test]
fn truncated_tcp_header_marks_tuple_uncertain() -> TestResult {
    let report = run_frames(
        None,
        &[
            fixture::tcp(100, 2, b"", 0)?,
            fixture::tcp(101, 0x18, b"payload", 0)?,
            partial_tcp_header()?,
        ],
    )?;
    assert!(
        report
            .sessions
            .first()
            .ok_or("missing session")?
            .generation_ambiguous
            && !report.complete
    );
    Ok(())
}

#[test]
fn truncated_header_leaves_other_tuple() -> TestResult {
    let report = run_frames(
        None,
        &[
            fixture::tcp(100, 2, b"", 0)?,
            super::support::tcp_ports(false, (40_001, 9_000), 100, 2, b"")?,
            partial_tcp_header()?,
        ],
    )?;
    assert_eq!(report.sessions.len(), 2);
    let find = |port| {
        report
            .sessions
            .iter()
            .find(|s| s.endpoints.iter().any(|e| e.port == port))
            .ok_or("missing tuple")
    };
    assert!(find(40_000)?.generation_ambiguous && !find(40_001)?.generation_ambiguous);
    Ok(())
}

#[test]
fn truncated_tail_remains_unresolved() -> TestResult {
    let report = run_frames(
        None,
        &[
            fixture::tcp(100, 2, b"", 0)?,
            fixture::tcp(101, 0x18, b"abc", 2)?,
            fixture::tcp(101, 0x18, b"abcde", 0)?,
        ],
    )?;
    let stream = first_stream(&report)?;
    let cov = stream.coverage.as_ref().ok_or("missing coverage")?;
    assert_eq!(
        (
            cov.missing_bytes,
            cov.omitted_bytes,
            cov.unique(),
            report.complete
        ),
        (0, 2, false, false)
    );
    assert_eq!(
        stream.runs().first().map(|r| r.bytes),
        Some(b"abc".as_slice())
    );
    Ok(())
}
