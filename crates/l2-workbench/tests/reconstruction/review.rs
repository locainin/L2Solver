use super::support::{fragment, frame, tcp};
use crate::{TestResult, first_coverage, first_stream, run_frames, run_tcp_with, udp_frag_hdr};
use l2_workbench::reconstruction::{Limits, ReconstructionReport, Reconstructor};

fn fragmented_udp_report() -> TestResult<ReconstructionReport> {
    run_frames(None, &[udp_frag_hdr()?, fragment(1, b"abcdef")?])
}

#[test]
fn tcp_observation_global_reconstruction_incomplete() -> TestResult {
    let mut engine = Reconstructor::new();
    engine.observe(1, &tcp(false, 100, 2, b"")?)?;
    for offset in 0..u32::try_from(l2_workbench::tcp_range::MAX_OBSERVATIONS)? {
        engine.observe(offset + 2, &tcp(false, 101 + offset, 0x10, b"X")?)?;
    }
    let report = engine.finish()?;
    assert_eq!(
        (
            first_coverage(&report)?.omitted_observations,
            report.complete,
            report.omitted_ranges,
            report.omitted_tcp_bytes,
            report.omitted_tcp_observations,
        ),
        (1, false, 1, 1, 1)
    );
    Ok(())
}

#[test]
fn fragment_observation_global_reconstruction_incomplete() -> TestResult {
    let mut engine = Reconstructor::new();
    let header = udp_frag_hdr()?;
    let max_obs = u32::try_from(l2_workbench::tcp_range::MAX_OBSERVATIONS)?;
    for packet in 1..=max_obs {
        engine.observe(packet, &header)?;
    }
    engine.observe(max_obs + 1, &fragment(1, b"abcdef")?)?;
    let report = engine.finish()?;
    assert_eq!(
        (
            report.complete,
            report.omitted_ranges,
            report.omitted_fragment_bytes,
            report.omitted_fragment_observations,
            report.udp.is_empty(),
        ),
        (false, 1, 6, 1, true)
    );
    Ok(())
}

#[test]
fn clipped_payload_not_fragment_provenance() -> TestResult {
    let report = fragmented_udp_report()?;
    let msg = report.udp.first().ok_or("missing recovered UDP")?;
    assert_eq!(
        (
            msg.fragment_candidate,
            msg.bytes.as_slice(),
            msg.origins.len()
        ),
        (Some(0), b"abcdef".as_slice(), 1)
    );
    Ok(())
}

#[test]
fn complete_fragment_identity_ambiguous_candidate() -> TestResult {
    let report = fragmented_udp_report()?;
    let dg = report
        .datagrams
        .first()
        .ok_or("missing fragment datagram")?;
    assert!(dg.complete && dg.identity_ambiguous);
    Ok(())
}

#[test]
fn tcp_episode_without_generation_ambiguous() -> TestResult {
    let report = run_tcp_with(None, &[(false, 500, 0x10, b"payload")])?;
    let session = report.sessions.first().ok_or("missing TCP episode")?;
    assert!(session.generation_ambiguous && !first_stream(&report)?.start_known);
    Ok(())
}

#[test]
fn same_sequence_new_ambiguous_generation() -> TestResult {
    let report = run_tcp_with(
        None,
        &[
            (false, 100, 0x02, b""),
            (false, 101, 0x10, b"old"),
            (false, 104, 0x11, b""),
            (false, 100, 0x02, b""),
            (false, 101, 0x10, b"new"),
        ],
    )?;
    assert_eq!(report.sessions.len(), 2);
    assert!(report.sessions.iter().all(|s| s.generation_ambiguous));
    Ok(())
}

#[test]
fn opposite_direction_new_ambiguous_generation() -> TestResult {
    let report = run_tcp_with(
        None,
        &[(true, 500, 0x10, b"observed"), (false, 100, 0x02, b"")],
    )?;
    assert_eq!(report.sessions.len(), 2);
    assert!(report.sessions.iter().all(|s| s.generation_ambiguous));
    Ok(())
}

#[test]
fn session_limit_counts_each_skipped_tcp_record() -> TestResult {
    let lim = Limits {
        sessions: 1,
        ..Limits::default()
    };
    let report = run_tcp_with(
        Some(lim),
        &[
            (false, 100, 0x02, b""),
            (false, 101, 0x10, b"first"),
            (false, 500, 0x02, b""),
            (false, 501, 0x10, b"later"),
        ],
    )?;
    assert_eq!(
        (
            report.omitted_tcp_records,
            first_stream(&report)?.packets.as_slice()
        ),
        (2, [1, 2].as_slice())
    );
    Ok(())
}

#[test]
fn datagram_limit_fragment_skipped_candidate() -> TestResult {
    let lim = Limits {
        datagrams: 1,
        ..Limits::default()
    };
    let report = run_frames(
        Some(lim),
        &[
            fragment(0x2000, &[0x9c, 0x40, 0x23, 0x45, 0, 15, 0, 0])?,
            fragment(1, b"first!!")?,
            frame(
                1,
                &fragment(0x2000, &[0x9c, 0x41, 0x23, 0x46, 0, 15, 0, 0])?,
            )?,
            frame(1, &fragment(1, b"second!")?)?,
        ],
    )?;
    assert_eq!(
        (
            report.datagrams.len(),
            report.omitted_fragments,
            report.complete
        ),
        (1, 2, false)
    );
    Ok(())
}
