use super::support::tcp;
use super::{TestResult, run_frames, truncated_frame, with_ack};
use l2_capture::CapturedFrame;
use l2_workbench::reconstruction::{HandshakeStatus as Hs, ReconstructionReport};

type SegSpec<'a> = (bool, u32, u8, &'a [u8], Option<u32>, usize);

fn seg(
    rev: bool,
    seq: u32,
    flags: u8,
    body: &[u8],
    ack: Option<u32>,
    cut: usize,
) -> TestResult<CapturedFrame> {
    let mut pkt = tcp(rev, seq, flags, body)?;
    if let Some(val) = ack {
        pkt = with_ack(&pkt, val)?;
    }
    if cut > 0 {
        pkt = truncated_frame(&pkt, cut)?;
    }
    Ok(pkt)
}

fn run_segs(specs: &[SegSpec<'_>]) -> TestResult<ReconstructionReport> {
    let frames = specs
        .iter()
        .map(|&(rev, seq, flags, body, ack, cut)| seg(rev, seq, flags, body, ack, cut))
        .collect::<TestResult<Vec<_>>>()?;
    run_frames(None, &frames)
}

type ValidCase<'a> = (&'a [SegSpec<'a>], (u32, u32, Option<u32>));
type IncompleteCase<'a> = (&'a [SegSpec<'a>], Hs, &'a [u32], bool);

#[test]
fn handshake_valid_three_way_and_payload_cases() -> TestResult {
    let valid_cases: [ValidCase<'_>; 3] = [
        (
            &[
                (false, 100, 2, b"", None, 0),
                (true, 900, 0x12, b"", Some(101), 0),
                (false, 101, 0x10, b"", Some(901), 0),
            ],
            (101, 901, Some(3)),
        ),
        (
            &[
                (false, u32::MAX, 2, b"ab", None, 0),
                (true, 900, 0x12, b"c", Some(2), 0),
                (false, 2, 0x10, b"", Some(902), 0),
            ],
            (2, 902, Some(3)),
        ),
        (
            &[
                (false, 100, 2, b"abcde", None, 2),
                (true, 900, 0x12, b"wxyz", Some(106), 2),
                (false, 106, 0x10, b"", Some(905), 0),
            ],
            (106, 905, Some(3)),
        ),
    ];
    for (specs, expected_witness) in valid_cases {
        let report = run_segs(specs)?;
        let hs = &report.sessions.first().ok_or("missing episode")?.handshake;
        let w = hs.matches.first().ok_or("missing handshake witness")?;
        assert_eq!(
            (hs.status, hs.mismatched_synack_packets.is_empty()),
            (Hs::ThreeWayObserved, true)
        );
        assert_eq!((w.syn_packet, w.synack_packet), (1, 2));
        assert_eq!(
            (
                w.initiator_next_sequence,
                w.responder_next_sequence,
                w.ack_packet
            ),
            expected_witness
        );
    }
    Ok(())
}

#[test]
fn handshake_rejects_early_missing_and_mismatched_acknowledgements() -> TestResult {
    let incomplete_cases: [IncompleteCase<'_>; 5] = [
        (
            &[
                (false, 100, 2, b"", None, 0),
                (false, 101, 0x10, b"", Some(901), 0),
                (true, 900, 0x12, b"", Some(102), 0),
            ],
            Hs::InitialSynOnly,
            &[3],
            true,
        ),
        (
            &[
                (false, 100, 2, b"", None, 0),
                (true, 900, 0x10, b"", Some(101), 0),
            ],
            Hs::InitialSynOnly,
            &[],
            true,
        ),
        (
            &[
                (false, 100, 2, b"", None, 0),
                (true, 900, 0x12, b"", Some(101), 0),
                (false, 101, 0, b"", Some(901), 0),
            ],
            Hs::SynSynAckObserved,
            &[],
            false,
        ),
        (
            &[
                (false, 100, 2, b"", None, 0),
                (true, 900, 0x12, b"", Some(101), 0),
                (false, 102, 0x10, b"", Some(901), 0),
            ],
            Hs::SynSynAckObserved,
            &[],
            false,
        ),
        (
            &[
                (false, 100, 2, b"", None, 0),
                (true, 900, 0x12, b"", Some(101), 0),
                (false, 101, 0x10, b"", Some(902), 0),
            ],
            Hs::SynSynAckObserved,
            &[],
            false,
        ),
    ];
    for (specs, status, mismatched, expect_empty_matches) in incomplete_cases {
        let report = run_segs(specs)?;
        let hs = &report.sessions.first().ok_or("missing episode")?.handshake;
        assert_eq!(
            (
                hs.status,
                hs.mismatched_synack_packets.as_slice(),
                hs.matches.is_empty()
            ),
            (status, mismatched, expect_empty_matches)
        );
        assert_eq!(hs.matches.first().and_then(|m| m.ack_packet), None);
    }
    Ok(())
}

#[test]
fn truncated_syn_retransmits_one_episode() -> TestResult {
    for (first_cut, second_cut) in [(2, 1), (5, 0), (0, 5)] {
        let report = run_segs(&[
            (false, 100, 2, b"abcde", None, first_cut),
            (false, 100, 2, b"abcde", None, second_cut),
            (true, 900, 0x12, b"", Some(106), 0),
            (false, 106, 0x10, b"", Some(901), 0),
        ])?;
        assert_eq!(report.sessions.len(), 1);
        let s = report.sessions.first().ok_or("missing episode")?;
        let w = s.handshake.matches.first().ok_or("missing witness")?;
        assert_eq!(
            (
                s.generation_ambiguous,
                s.handshake.status,
                s.handshake.matches.len()
            ),
            (false, Hs::ThreeWayObserved, 1)
        );
        assert_eq!(
            (w.syn_packet, w.initiator_next_sequence, w.ack_packet),
            (1, 106, Some(4))
        );
    }
    Ok(())
}

#[test]
fn repeated_or_divergent_syns_split_ambiguous_episodes() -> TestResult {
    let split_cases: [(&[SegSpec<'_>], Option<Hs>, Option<Hs>); 3] = [
        // Repeated SYN after handshake
        (
            &[
                (false, 100, 2, b"abcde", None, 0),
                (true, 900, 0x12, b"", Some(106), 0),
                (false, 106, 0x10, b"", Some(901), 0),
                (false, 100, 2, b"abcde", None, 0),
            ],
            Some(Hs::ThreeWayObserved),
            None,
        ),
        // Divergent SYN extent
        (
            &[
                (false, 100, 2, b"abcde", None, 2),
                (false, 100, 2, b"abcd", None, 1),
            ],
            None,
            None,
        ),
        // Responder RST followed by repeated SYN
        (
            &[
                (false, 100, 2, b"", None, 0),
                (true, 900, 0x12, b"", Some(101), 0),
                (true, 901, 4, b"", None, 0),
                (false, 100, 2, b"", None, 0),
            ],
            None,
            Some(Hs::InitialSynOnly),
        ),
    ];
    for (specs, first_status, last_status) in split_cases {
        let report = run_segs(specs)?;
        assert_eq!(report.sessions.len(), 2);
        assert!(report.sessions.iter().all(|s| s.generation_ambiguous));
        if let Some(expected) = first_status {
            assert_eq!(
                report.sessions.first().map(|s| s.handshake.status),
                Some(expected)
            );
        }
        if let Some(expected) = last_status {
            let later = report.sessions.last().ok_or("missing later episode")?;
            assert_eq!(
                (later.handshake.status, later.handshake.matches.is_empty()),
                (expected, true)
            );
        }
    }
    Ok(())
}

#[test]
fn syn_retransmission_reports_conflict() -> TestResult {
    let report = run_segs(&[
        (false, 100, 2, b"abcde", None, 0),
        (false, 100, 2, b"abXde", None, 0),
    ])?;
    assert_eq!(report.sessions.len(), 1);
    let stream = report
        .sessions
        .first()
        .ok_or("missing episode")?
        .directions
        .iter()
        .find(|s| s.packets.contains(&1))
        .ok_or("missing stream")?;
    assert_eq!(
        stream.coverage.as_ref().map(|c| c.conflicting_bytes),
        Some(1)
    );
    Ok(())
}

#[test]
fn syn_payload_order_completes_handshake() -> TestResult {
    let bare = (false, 100, 2, b"".as_slice(), None, 0);
    let payload = (false, 100, 2, b"abcde".as_slice(), None, 5);
    for (first, second, expected_syn) in [(bare, payload, 2), (payload, bare, 1)] {
        let report = run_segs(&[
            first,
            second,
            (false, 100, 2, b"abcde", None, 0),
            (true, 900, 0x12, b"", Some(106), 0),
            (false, 106, 0x10, b"", Some(901), 0),
        ])?;
        assert_eq!(report.sessions.len(), 1);
        let hs = &report.sessions.first().ok_or("missing episode")?.handshake;
        assert_eq!(
            (
                hs.status,
                hs.mismatched_synack_packets.len(),
                hs.matches.len(),
                hs.matches.first().map(|m| m.syn_packet)
            ),
            (Hs::ThreeWayObserved, 0, 1, Some(expected_syn))
        );
    }
    Ok(())
}

#[test]
fn synack_retransmissions_use_declared_extent() -> TestResult {
    for (payload, cut, expected) in [
        (b"abcde".as_slice(), 0, &[906][..]),
        (b"abcd", 1, &[906, 905][..]),
    ] {
        let report = run_segs(&[
            (false, 100, 2, b"", None, 0),
            (true, 900, 0x12, b"abcde", Some(101), 2),
            (true, 900, 0x12, payload, Some(101), cut),
        ])?;
        let observed: Vec<_> = report
            .sessions
            .first()
            .ok_or("missing episode")?
            .handshake
            .matches
            .iter()
            .map(|m| m.responder_next_sequence)
            .collect();
        assert_eq!(observed, expected);
    }
    Ok(())
}

#[test]
fn contradictory_syn_flags_cannot_initiator() -> TestResult {
    for flags in [3, 6] {
        let report = run_segs(&[(false, 100, flags, b"", None, 0)])?;
        let s = report.sessions.first().ok_or("missing episode")?;
        assert!(s.initiator.is_none() && s.handshake.status == Hs::NoInitialSyn);
    }
    Ok(())
}
