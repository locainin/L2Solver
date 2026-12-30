#[path = "../../../crates/l2-workbench/tests/reconstruction/fragment.rs"]
mod fragment;
#[path = "../../fuzz_targets/workbench/recovery_framing.rs"]
mod framing;
#[path = "../../../crates/l2-workbench/tests/reconstruction/ipv4.rs"]
mod ipv4;
#[path = "../../fuzz_targets/workbench/reconstruction.rs"]
mod reconstruction;
#[path = "../../../crates/l2-workbench/tests/reconstruction/tcp.rs"]
mod tcp;

use l2_capture::CapturedFrame;
use l2_workbench::{
    reconstruction::{ReconstructionReport, Reconstructor},
    tcp_range::SpanStatus,
};
use l2solver_fuzz::support;
use std::{error::Error, panic::AssertUnwindSafe};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn reconstructed(payload: &[u8]) -> TestResult<(ReconstructionReport, [CapturedFrame; 4])> {
    reconstructed_with_ports(payload, [0x9c, 0x40, 0x23, 0x45])
}

fn reconstructed_with_ports(
    payload: &[u8],
    ports: [u8; 4],
) -> TestResult<(ReconstructionReport, [CapturedFrame; 4])> {
    let length = u16::try_from(payload.len() + 8)?;
    let mut udp_header = ports.to_vec();
    udp_header.extend_from_slice(&length.to_be_bytes());
    udp_header.extend_from_slice(&[0, 0]);
    let frames = [
        fragment::fragment(0x2000, &udp_header)?,
        fragment::fragment(1, payload)?,
        tcp::tcp(false, u32::MAX, 0x02, b"")?,
        tcp::tcp(false, 0, 0x10, payload)?,
    ];
    let mut reconstructor = Reconstructor::new();
    for (number, frame) in (1..).zip(&frames) {
        reconstructor.observe(number, frame)?;
    }
    Ok((reconstructor.finish()?, frames))
}

#[test]
fn framing_oracle_counts_compact_continuations() -> TestResult {
    // Exceed the eight-range preview, then exercise a multi-byte length and a tail
    let mut payload = vec![0; 16];
    payload.extend_from_slice(&[b'A'; 130]);
    payload.extend_from_slice(&[0, b'B']);
    let (report, _) = reconstructed(&payload)?;
    framing::exercise_reconstructed_framing(&report);
    framing::exercise(&payload);
    Ok(())
}

#[test]
fn oracle_accepts_complete_report() -> TestResult {
    for (payload, ports) in [
        (b"\0".as_slice(), [0x9c, 0x40, 0x23, 0x45]),
        (
            b"independent packet payload".as_slice(),
            [0x9c, 0x40, 0x23, 0x45],
        ),
        (b"generated ports".as_slice(), [0, 0, 0, 0]),
        (b"generated ports".as_slice(), [0x80, 0, 0, 1]),
    ] {
        let (report, frames) = reconstructed_with_ports(payload, ports)?;
        reconstruction::check_report(&report, &frames, payload);
    }
    Ok(())
}

#[test]
fn oracle_rejects_damaged_output() -> TestResult {
    let payload = b"independent packet payload";
    for damage in [
        "datagram",
        "datagram_coverage",
        "datagram_observed_count",
        "datagram_span_status",
        "datagram_span_omitted",
        "datagram_origin",
        "datagram_endpoint",
        "datagram_scope",
        "udp",
        "udp_bytes",
        "udp_attribution",
        "udp_endpoint",
        "udp_scope",
        "session",
        "session_scope",
        "tcp_bytes",
        "tcp_direction",
    ] {
        let (mut report, frames) = reconstructed(payload)?;
        damage_report(&mut report, damage)?;
        assert_rejected(&report, &frames, payload, damage);
    }
    Ok(())
}

fn damage_report(report: &mut ReconstructionReport, damage: &str) -> TestResult {
    if damage.starts_with("datagram") {
        return damage_datagram(report, damage);
    }
    damage_transport(report, damage)
}

fn damage_datagram(report: &mut ReconstructionReport, damage: &str) -> TestResult {
    match damage {
        "datagram" => report.datagrams.clear(),
        "datagram_coverage" => {
            let datagram = report.datagrams.first_mut().ok_or("missing datagram")?;
            datagram.coverage = None;
        }
        "datagram_observed_count" => {
            let coverage = datagram_coverage(report)?;
            coverage.observed_bytes = 0;
        }
        "datagram_span_status" => {
            let span = datagram_coverage(report)?
                .spans
                .first_mut()
                .ok_or("missing datagram span")?;
            span.status = SpanStatus::Gap;
        }
        "datagram_span_omitted" => {
            let span = datagram_coverage(report)?
                .spans
                .first_mut()
                .ok_or("missing datagram span")?;
            span.omitted_observation = true;
        }
        "datagram_origin" => {
            let origin = report
                .datagrams
                .first_mut()
                .and_then(|datagram| datagram.origins.first_mut())
                .ok_or("missing datagram origin")?;
            origin.packet = 4;
            origin.frame_offset = 54;
        }
        "datagram_endpoint" => {
            let datagram = report.datagrams.first_mut().ok_or("missing datagram")?;
            std::mem::swap(&mut datagram.source, &mut datagram.destination);
        }
        "datagram_scope" => {
            report
                .datagrams
                .first_mut()
                .ok_or("missing datagram")?
                .scope
                .interface ^= 1;
        }
        _ => return Err("unknown datagram damage".into()),
    }
    Ok(())
}

fn damage_transport(report: &mut ReconstructionReport, damage: &str) -> TestResult {
    match damage {
        "udp" => report.udp.clear(),
        "udp_bytes" => report.udp.first_mut().ok_or("missing UDP")?.bytes.clear(),
        "udp_attribution" => {
            let message = report.udp.first_mut().ok_or("missing UDP")?;
            message.packet = 4;
            message.fragment_candidate = None;
        }
        "udp_endpoint" => {
            let message = report.udp.first_mut().ok_or("missing UDP")?;
            std::mem::swap(&mut message.source, &mut message.destination);
        }
        "udp_scope" => {
            report.udp.first_mut().ok_or("missing UDP")?.scope.interface ^= 1;
        }
        "session" => report.sessions.clear(),
        "session_scope" => {
            report
                .sessions
                .first_mut()
                .ok_or("missing session")?
                .scope
                .interface ^= 1;
        }
        "tcp_bytes" => {
            let bytes = report
                .sessions
                .iter_mut()
                .flat_map(|session| &mut session.directions)
                .filter_map(|direction| direction.coverage.as_mut())
                .flat_map(|coverage| &mut coverage.spans)
                .find_map(|span| span.bytes.as_mut())
                .ok_or("missing TCP bytes")?;
            bytes.clear();
        }
        "tcp_direction" => {
            let [left, right] = &mut report
                .sessions
                .first_mut()
                .ok_or("missing session")?
                .directions;
            std::mem::swap(&mut left.coverage, &mut right.coverage);
            std::mem::swap(&mut left.origins, &mut right.origins);
        }
        _ => return Err("unknown transport damage".into()),
    }
    Ok(())
}

fn datagram_coverage(
    report: &mut ReconstructionReport,
) -> TestResult<&mut l2_workbench::reconstruction::Coverage> {
    report
        .datagrams
        .first_mut()
        .and_then(|datagram| datagram.coverage.as_mut())
        .ok_or_else(|| "missing datagram coverage".into())
}

#[test]
fn oracle_rejects_invalid_udp_origins() -> TestResult {
    let payload = b"independent packet payload";
    for damage in ["offset", "length", "source", "extra_source"] {
        let (mut report, frames) = reconstructed(payload)?;
        let message = report.udp.first_mut().ok_or("missing UDP")?;
        let origin = message.origins.first_mut().ok_or("missing UDP origin")?;
        match damage {
            "offset" => {
                origin.frame_offset = origin
                    .frame_offset
                    .checked_sub(1)
                    .ok_or("zero UDP offset")?;
            }
            "length" => {
                origin.length = origin.length.checked_sub(1).ok_or("zero UDP length")?;
            }
            "source" => {
                origin.packet = 4;
                origin.frame_offset = 54;
            }
            "extra_source" => {
                let mut extra = origin.clone();
                extra.packet = 4;
                extra.frame_offset = 54;
                message.origins.push(extra);
            }
            _ => return Err("unknown UDP damage".into()),
        }
        assert_rejected(&report, &frames, payload, damage);
    }
    Ok(())
}

#[test]
fn oracle_rejects_invalid_tcp_origins() -> TestResult {
    let payload = b"independent packet payload";
    for damage in ["offset", "source", "extra_source", "empty_direction"] {
        let (mut report, frames) = reconstructed(payload)?;
        damage_tcp_origin(&mut report, damage)?;
        assert_rejected(&report, &frames, payload, damage);
    }
    Ok(())
}

fn damage_tcp_origin(report: &mut ReconstructionReport, damage: &str) -> TestResult {
    let direction = report
        .sessions
        .iter_mut()
        .flat_map(|session| &mut session.directions)
        .find(|direction| direction.origins.iter().any(|origin| origin.length != 0))
        .ok_or("missing TCP direction")?;
    let origin = direction
        .origins
        .iter_mut()
        .find(|origin| origin.length != 0)
        .ok_or("missing TCP origin")?;
    match damage {
        "offset" => {
            origin.frame_offset = origin
                .frame_offset
                .checked_sub(1)
                .ok_or("zero TCP offset")?;
        }
        "source" => {
            origin.packet = 2;
            origin.frame_offset = 34;
        }
        "extra_source" => {
            let mut extra = origin.clone();
            extra.packet = 2;
            extra.frame_offset = 34;
            direction.origins.push(extra);
        }
        "empty_direction" => {
            let mut extra = origin.clone();
            extra.packet = 2;
            extra.frame_offset = 34;
            let empty = report
                .sessions
                .iter_mut()
                .flat_map(|session| &mut session.directions)
                .find(|direction| direction.coverage.is_none())
                .ok_or("missing empty TCP direction")?;
            empty.origins.push(extra);
        }
        _ => return Err("unknown TCP damage".into()),
    }
    Ok(())
}

fn assert_rejected(
    report: &ReconstructionReport,
    frames: &[CapturedFrame],
    payload: &[u8],
    damage: &str,
) {
    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        reconstruction::check_report(report, frames, payload);
    }));
    assert!(result.is_err(), "oracle accepted {damage}");
}
