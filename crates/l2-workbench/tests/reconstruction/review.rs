use super::support::{fragment, frame, tcp};
use super::{TestResult, first_coverage, first_stream, run_frames, run_tcp_with, udp_frag_hdr};
use l2_workbench::reconstruction::{Limits, Reconstructor};

#[test]
fn tcp_and_fragment_observation_limits_mark_reconstruction_incomplete() -> TestResult {
    let max_obs = u32::try_from(l2_workbench::tcp_range::MAX_OBSERVATIONS)?;
    let mut tcp_engine = Reconstructor::new();
    tcp_engine.observe(1, &tcp(false, 100, 2, b"")?)?;
    for offset in 0..max_obs {
        tcp_engine.observe(offset + 2, &tcp(false, 101 + offset, 0x10, b"X")?)?;
    }
    let report = tcp_engine.finish()?;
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

    let mut frag_engine = Reconstructor::new();
    let header = udp_frag_hdr()?;
    for packet in 1..=max_obs {
        frag_engine.observe(packet, &header)?;
    }
    frag_engine.observe(max_obs + 1, &fragment(1, b"abcdef")?)?;
    let report = frag_engine.finish()?;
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
fn fragmented_udp_preserves_clipped_provenance_and_ambiguous_datagram_identity() -> TestResult {
    let report = run_frames(None, &[udp_frag_hdr()?, fragment(1, b"abcdef")?])?;
    let msg = report.udp.first().ok_or("missing recovered UDP")?;
    assert_eq!(
        (
            msg.fragment_candidate,
            msg.bytes.as_slice(),
            msg.origins.len()
        ),
        (Some(0), b"abcdef".as_slice(), 1)
    );
    let dg = report
        .datagrams
        .first()
        .ok_or("missing fragment datagram")?;
    assert!(dg.complete && dg.identity_ambiguous);
    Ok(())
}

#[test]
fn ambiguous_tcp_generations_and_missing_start() -> TestResult {
    type TcpSeg<'a> = (bool, u32, u8, &'a [u8]);
    let mid = run_tcp_with(None, &[(false, 500, 0x10, b"payload")])?;
    let session = mid.sessions.first().ok_or("missing TCP episode")?;
    assert!(session.generation_ambiguous && !first_stream(&mid)?.start_known);

    let split_cases: [&[TcpSeg<'_>]; 2] = [
        &[
            (false, 100, 0x02, b""),
            (false, 101, 0x10, b"old"),
            (false, 104, 0x11, b""),
            (false, 100, 0x02, b""),
            (false, 101, 0x10, b"new"),
        ],
        &[(true, 500, 0x10, b"observed"), (false, 100, 0x02, b"")],
    ];
    for specs in split_cases {
        let report = run_tcp_with(None, specs)?;
        assert_eq!(report.sessions.len(), 2);
        assert!(report.sessions.iter().all(|s| s.generation_ambiguous));
    }
    Ok(())
}

#[test]
fn session_and_datagram_limits_count_skipped_records() -> TestResult {
    let tcp_rep = run_tcp_with(
        Some(Limits {
            sessions: 1,
            ..Limits::default()
        }),
        &[
            (false, 100, 0x02, b""),
            (false, 101, 0x10, b"first"),
            (false, 500, 0x02, b""),
            (false, 501, 0x10, b"later"),
        ],
    )?;
    assert_eq!(
        (
            tcp_rep.omitted_tcp_records,
            first_stream(&tcp_rep)?.packets.as_slice()
        ),
        (2, [1, 2].as_slice())
    );

    let dg_rep = run_frames(
        Some(Limits {
            datagrams: 1,
            ..Limits::default()
        }),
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
            dg_rep.datagrams.len(),
            dg_rep.omitted_fragments,
            dg_rep.complete
        ),
        (1, 2, false)
    );
    Ok(())
}
