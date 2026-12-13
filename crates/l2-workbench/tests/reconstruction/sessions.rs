use super::support::tcp_ports;
use crate::TestResult;
use l2_workbench::{
    protocol::{ByteRange, Direction, ProtocolLimits, discover_reconstructed_framing_with_limits},
    reconstruction::{Limits, Origin, ReconstructionReport, Reconstructor},
};
use std::time::Instant;

const A: (u16, u16) = (40_000, 9_000);
const B: (u16, u16) = (40_001, 9_001);
const C: (u16, u16) = (40_002, 9_002);

type PortPacket<'a> = (bool, (u16, u16), u32, u8, &'a [u8]);

fn observe_ports(engine: &mut Reconstructor, packets: &[PortPacket<'_>]) -> TestResult {
    for (idx, &(rev, ports, seq, flags, payload)) in packets.iter().enumerate() {
        assert!(engine.observe(
            u32::try_from(idx + 1)?,
            &tcp_ports(rev, ports, seq, flags, payload)?
        )?);
    }
    Ok(())
}

#[test]
fn mixed_generations() -> TestResult {
    let mut engine = Reconstructor::new();
    observe_ports(
        &mut engine,
        &[
            (false, A, 100, 0x02, b""),
            (false, A, 100, 0x02, b""),
            (false, B, 500, 0x02, b""),
            (false, A, 101, 0x18, b"old"),
            (false, C, 1000, 0x02, b""),
            (false, A, 200, 0x02, b""),
            (false, A, 201, 0x18, b"new"),
            (false, B, 501, 0x18, b"bee"),
            (false, B, 700, 0x02, b""),
            // A reused sequence still starts a generation after payload progress
            (false, A, 200, 0x02, b""),
            (false, A, 201, 0x18, b"end"),
            (false, C, 1001, 0x18, b"see"),
            (false, B, 701, 0x18, b"two"),
            (true, C, 4000, 0x18, b"back"),
        ],
    )?;
    let source = format!("sha256:{}", l2_workbench::sha256(b"mixed generations"));
    let report = engine.finish_for_source(&source, 14)?;

    assert_eq!(
        (
            report.complete,
            report.omitted_tcp_records,
            report.sessions.len()
        ),
        (true, 0, 6)
    );
    let sessions: Vec<_> = report
        .sessions
        .iter()
        .map(|s| {
            let ([l, r], [fwd, rev]) = (&s.endpoints, &s.directions);
            (
                s.first_packet,
                (l.port, r.port),
                s.generation_ambiguous,
                fwd.packets.as_slice(),
                rev.packets.as_slice(),
            )
        })
        .collect();
    assert_eq!(
        sessions,
        vec![
            (1, A, true, [1, 2, 4].as_slice(), [].as_slice()),
            (3, B, true, [3, 8].as_slice(), [].as_slice()),
            (5, C, false, [5, 12].as_slice(), [14].as_slice()),
            (6, A, true, [6, 7].as_slice(), [].as_slice()),
            (9, B, true, [9, 13].as_slice(), [].as_slice()),
            (10, A, true, [10, 11].as_slice(), [].as_slice()),
        ]
    );
    assert_trace(&report, &source)?;
    // The digest covers every serialized report field, including session order and identity
    assert_eq!(
        l2_workbench::sha256(&serde_json::to_vec(&report)?),
        "10de71be699c7378d732e989dafaf12b56735819ec1cfdab1ccc493ed8515d12"
    );
    Ok(())
}

fn assert_trace(report: &ReconstructionReport, source: &str) -> TestResult {
    let framing =
        discover_reconstructed_framing_with_limits(source, report, ProtocolLimits::default())?;
    let expected = [
        (1, 4, Direction::FirstToSecond, b"old".as_slice()),
        (3, 8, Direction::FirstToSecond, b"bee"),
        (5, 12, Direction::FirstToSecond, b"see"),
        (5, 14, Direction::SecondToFirst, b"back"),
        (6, 7, Direction::FirstToSecond, b"new"),
        (9, 13, Direction::FirstToSecond, b"two"),
        (10, 11, Direction::FirstToSecond, b"end"),
    ];
    assert_eq!(framing.runs.len(), expected.len());
    for (run, (session, packet, direction, bytes)) in framing.runs.iter().zip(expected) {
        let stream = framing
            .streams
            .get(run.stream_index)
            .ok_or("missing stream")?;
        assert_eq!(
            (
                stream.context.source.as_str(),
                stream.context.session,
                stream.context.direction,
                run.bytes
            ),
            (source, session, direction, bytes)
        );
        let mapping = run.map_range(ByteRange {
            start: 0,
            end: bytes.len(),
        })?;
        assert_eq!(
            mapping.origins,
            vec![Origin {
                packet,
                frame_offset: 54,
                offset: 0,
                length: bytes.len()
            }]
        );
    }
    Ok(())
}

#[test]
fn reused_tuple_at_limit() -> TestResult {
    let mut engine = Reconstructor::with_limits(Limits {
        sessions: 1,
        ..Limits::default()
    })?;
    observe_ports(
        &mut engine,
        &[
            (false, A, 100, 0x02, b""),
            (false, A, 100, 0x02, b""),
            (false, A, 101, 0x18, b"old"),
            (false, A, 200, 0x02, b""),
            (false, A, 201, 0x18, b"new"),
            (false, B, 500, 0x02, b""),
        ],
    )?;
    let report = engine.finish()?;
    assert_eq!(
        (
            report.complete,
            report.omitted_tcp_records,
            report.sessions.len()
        ),
        (false, 3, 1)
    );
    let s = report.sessions.first().ok_or("missing retained session")?;
    assert_eq!(
        (
            s.generation_ambiguous,
            s.first_packet,
            s.directions.first().map(|d| d.packets.as_slice())
        ),
        (true, 1, Some([1, 2, 3].as_slice()))
    );
    Ok(())
}

#[test]
fn other_tuple_at_limit() -> TestResult {
    let mut engine = Reconstructor::with_limits(Limits {
        sessions: 1,
        ..Limits::default()
    })?;
    // Once any generation is omitted, later TCP records cannot be assigned
    observe_ports(
        &mut engine,
        &[
            (false, A, 100, 0x02, b""),
            (false, B, 500, 0x02, b""),
            (false, A, 200, 0x02, b""),
        ],
    )?;
    let report = engine.finish()?;
    assert_eq!(
        (
            report.complete,
            report.omitted_tcp_records,
            report.sessions.len()
        ),
        (false, 2, 1)
    );
    let s = report.sessions.first().ok_or("missing retained session")?;
    assert_eq!(
        (
            s.generation_ambiguous,
            s.directions.first().map(|d| d.packets.as_slice())
        ),
        (false, Some([1].as_slice()))
    );
    Ok(())
}

#[test]
#[ignore = "manual timing contract for repeated TCP tuple generations"]
fn many_generations() -> TestResult {
    const GENERATIONS: u32 = 25_000;
    let count = usize::try_from(GENERATIONS)?;
    let mut engine = Reconstructor::with_limits(Limits {
        units: count,
        sessions: count,
        ..Limits::default()
    })?;
    for record in 1..=GENERATIONS {
        assert!(engine.observe(record, &tcp_ports(false, A, record, 0x02, b"")?)?);
    }
    let start = Instant::now();
    let report = engine.finish()?;
    eprintln!("{GENERATIONS} generations: {:?}", start.elapsed());
    assert_eq!(
        (
            report.complete,
            report.omitted_tcp_records,
            report.sessions.len()
        ),
        (true, 0, count)
    );
    for (record, s) in (1..=GENERATIONS).zip(&report.sessions) {
        assert_eq!(
            (
                s.first_packet,
                s.generation_ambiguous,
                s.directions.first().map(|d| d.packets.as_slice())
            ),
            (record, true, Some([record].as_slice()))
        );
    }
    Ok(())
}
