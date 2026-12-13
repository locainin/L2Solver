use super::support::tcp;
use crate::{TestResult, run_frames, truncated_frame, with_ack};
use l2_capture::CapturedFrame;
use l2_workbench::reconstruction::HandshakeStatus as Hs;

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

#[test]
fn handshake_requires_both_acknowledgements() -> TestResult {
    let report = run_frames(
        None,
        &[
            seg(false, 100, 2, b"", None, 0)?,
            seg(true, 900, 0x12, b"", Some(101), 0)?,
            seg(false, 101, 0x10, b"", Some(901), 0)?,
        ],
    )?;
    let hs = &report.sessions.first().ok_or("missing episode")?.handshake;
    assert_eq!(hs.status, Hs::ThreeWayObserved);
    assert_eq!(
        hs.matches
            .first()
            .map(|m| (m.syn_packet, m.synack_packet, m.ack_packet)),
        Some((1, 2, Some(3)))
    );
    Ok(())
}

#[test]
fn incorrect_early_cannot_qualify_handshake() -> TestResult {
    let report = run_frames(
        None,
        &[
            seg(false, 100, 2, b"", None, 0)?,
            seg(false, 101, 0x10, b"", Some(901), 0)?,
            seg(true, 900, 0x12, b"", Some(102), 0)?,
        ],
    )?;
    let hs = &report.sessions.first().ok_or("missing episode")?.handshake;
    assert_eq!(
        (
            hs.status,
            hs.mismatched_synack_packets.as_slice(),
            hs.matches.is_empty()
        ),
        (Hs::InitialSynOnly, [3].as_slice(), true)
    );
    Ok(())
}

#[test]
fn ack_responder_cannot_qualify_syn() -> TestResult {
    let report = run_frames(
        None,
        &[
            seg(false, 100, 2, b"", None, 0)?,
            seg(true, 900, 0x10, b"", Some(101), 0)?,
        ],
    )?;
    let hs = &report.sessions.first().ok_or("missing episode")?.handshake;
    assert_eq!(
        (hs.status, hs.matches.is_empty()),
        (Hs::InitialSynOnly, true)
    );
    Ok(())
}

#[test]
fn final_ack_expected_sequence_values() -> TestResult {
    for (flags, seq, ack) in [(0, 101, 901), (0x10, 102, 901), (0x10, 101, 902)] {
        let report = run_frames(
            None,
            &[
                seg(false, 100, 2, b"", None, 0)?,
                seg(true, 900, 0x12, b"", Some(101), 0)?,
                seg(false, seq, flags, b"", Some(ack), 0)?,
            ],
        )?;
        let hs = &report.sessions.first().ok_or("missing episode")?.handshake;
        assert_eq!(
            (hs.status, hs.matches.first().and_then(|m| m.ack_packet)),
            (Hs::SynSynAckObserved, None)
        );
    }
    Ok(())
}

#[test]
fn syn_payload_part_acknowledgement_constraints() -> TestResult {
    let report = run_frames(
        None,
        &[
            seg(false, u32::MAX, 2, b"ab", None, 0)?,
            seg(true, 900, 0x12, b"c", Some(2), 0)?,
            seg(false, 2, 0x10, b"", Some(902), 0)?,
        ],
    )?;
    assert_eq!(
        report
            .sessions
            .first()
            .ok_or("missing episode")?
            .handshake
            .status,
        Hs::ThreeWayObserved
    );
    Ok(())
}

#[test]
fn truncated_syn_payload_advances_sequences() -> TestResult {
    let report = run_frames(
        None,
        &[
            seg(false, 100, 2, b"abcde", None, 2)?,
            seg(true, 900, 0x12, b"wxyz", Some(106), 2)?,
            seg(false, 106, 0x10, b"", Some(905), 0)?,
        ],
    )?;
    let hs = &report.sessions.first().ok_or("missing episode")?.handshake;
    let w = hs.matches.first().ok_or("missing handshake witness")?;
    assert_eq!(
        (hs.status, hs.mismatched_synack_packets.is_empty()),
        (Hs::ThreeWayObserved, true)
    );
    assert_eq!(
        (
            w.initiator_next_sequence,
            w.responder_next_sequence,
            w.ack_packet
        ),
        (106, 905, Some(3))
    );
    Ok(())
}

#[test]
fn truncated_syn_retransmits_one_episode() -> TestResult {
    for (first_cut, second_cut) in [(2, 1), (5, 0), (0, 5)] {
        let report = run_frames(
            None,
            &[
                seg(false, 100, 2, b"abcde", None, first_cut)?,
                seg(false, 100, 2, b"abcde", None, second_cut)?,
                seg(true, 900, 0x12, b"", Some(106), 0)?,
                seg(false, 106, 0x10, b"", Some(901), 0)?,
            ],
        )?;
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
fn repeated_syn_splits_after_handshake() -> TestResult {
    let report = run_frames(
        None,
        &[
            seg(false, 100, 2, b"abcde", None, 0)?,
            seg(true, 900, 0x12, b"", Some(106), 0)?,
            seg(false, 106, 0x10, b"", Some(901), 0)?,
            seg(false, 100, 2, b"abcde", None, 0)?,
        ],
    )?;
    assert_eq!(report.sessions.len(), 2);
    assert!(report.sessions.iter().all(|s| s.generation_ambiguous));
    assert_eq!(
        report.sessions.first().map(|s| s.handshake.status),
        Some(Hs::ThreeWayObserved)
    );
    Ok(())
}

#[test]
fn different_syn_extent_splits_episode() -> TestResult {
    let report = run_frames(
        None,
        &[
            seg(false, 100, 2, b"abcde", None, 2)?,
            seg(false, 100, 2, b"abcd", None, 1)?,
        ],
    )?;
    assert_eq!(report.sessions.len(), 2);
    assert!(report.sessions.iter().all(|s| s.generation_ambiguous));
    Ok(())
}

#[test]
fn syn_retransmission_reports_conflict() -> TestResult {
    let report = run_frames(
        None,
        &[
            seg(false, 100, 2, b"abcde", None, 0)?,
            seg(false, 100, 2, b"abXde", None, 0)?,
        ],
    )?;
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
    for (bare_first, expected_syn) in [(true, 2), (false, 1)] {
        let (bare, payload) = (
            seg(false, 100, 2, b"", None, 0)?,
            seg(false, 100, 2, b"abcde", None, 5)?,
        );
        let (first, second) = if bare_first {
            (bare, payload)
        } else {
            (payload, bare)
        };
        let report = run_frames(
            None,
            &[
                first,
                second,
                seg(false, 100, 2, b"abcde", None, 0)?,
                seg(true, 900, 0x12, b"", Some(106), 0)?,
                seg(false, 106, 0x10, b"", Some(901), 0)?,
            ],
        )?;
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
        let report = run_frames(
            None,
            &[
                seg(false, 100, 2, b"", None, 0)?,
                seg(true, 900, 0x12, b"abcde", Some(101), 2)?,
                seg(true, 900, 0x12, payload, Some(101), cut)?,
            ],
        )?;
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
        let report = run_frames(None, &[seg(false, 100, flags, b"", None, 0)?])?;
        let s = report.sessions.first().ok_or("missing episode")?;
        assert!(s.initiator.is_none() && s.handshake.status == Hs::NoInitialSyn);
    }
    Ok(())
}

#[test]
fn responder_close_syn_generation_ambiguity() -> TestResult {
    let report = run_frames(
        None,
        &[
            seg(false, 100, 2, b"", None, 0)?,
            seg(true, 900, 0x12, b"", Some(101), 0)?,
            seg(true, 901, 4, b"", None, 0)?,
            seg(false, 100, 2, b"", None, 0)?,
        ],
    )?;
    assert_eq!(report.sessions.len(), 2);
    assert!(report.sessions.iter().all(|s| s.generation_ambiguous));
    let later = report.sessions.last().ok_or("missing later episode")?;
    assert_eq!(
        (later.handshake.status, later.handshake.matches.is_empty()),
        (Hs::InitialSynOnly, true)
    );
    Ok(())
}
