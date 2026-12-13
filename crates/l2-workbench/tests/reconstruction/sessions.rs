use super::support::tcp_ports;
use l2_workbench::{
    protocol::{ByteRange, Direction, ProtocolLimits, discover_reconstructed_framing_with_limits},
    reconstruction::{Limits, Origin, ReconstructionReport, Reconstructor},
};
use std::{error::Error, time::Instant};

const A: (u16, u16) = (40_000, 9_000);
const B: (u16, u16) = (40_001, 9_001);
const C: (u16, u16) = (40_002, 9_002);

#[test]
fn mixed_generations() -> Result<(), Box<dyn Error>> {
    let packets = [
        (false, A, 100, 0x02, b"".as_slice()),
        (false, A, 100, 0x02, b"".as_slice()),
        (false, B, 500, 0x02, b"".as_slice()),
        (false, A, 101, 0x18, b"old".as_slice()),
        (false, C, 1000, 0x02, b"".as_slice()),
        (false, A, 200, 0x02, b"".as_slice()),
        (false, A, 201, 0x18, b"new".as_slice()),
        (false, B, 501, 0x18, b"bee".as_slice()),
        (false, B, 700, 0x02, b"".as_slice()),
        // A reused sequence still starts a generation after payload progress
        (false, A, 200, 0x02, b"".as_slice()),
        (false, A, 201, 0x18, b"end".as_slice()),
        (false, C, 1001, 0x18, b"see".as_slice()),
        (false, B, 701, 0x18, b"two".as_slice()),
        (true, C, 4000, 0x18, b"back".as_slice()),
    ];
    let mut engine = Reconstructor::new();
    for (index, (reverse, ports, sequence, flags, payload)) in packets.into_iter().enumerate() {
        let record = u32::try_from(index + 1)?;
        assert!(engine.observe(
            record,
            &tcp_ports(reverse, ports, sequence, flags, payload)?
        )?);
    }
    let source = format!("sha256:{}", l2_workbench::sha256(b"mixed generations"));
    let report = engine.finish_for_source(&source, 14)?;

    assert!(report.complete);
    assert_eq!(report.omitted_tcp_records, 0);
    assert_eq!(report.sessions.len(), 6);
    let sessions: Vec<_> = report
        .sessions
        .iter()
        .map(|session| {
            let [left, right] = &session.endpoints;
            let [forward, reverse] = &session.directions;
            (
                session.first_packet,
                (left.port, right.port),
                session.generation_ambiguous,
                forward.packets.as_slice(),
                reverse.packets.as_slice(),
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

fn assert_trace(report: &ReconstructionReport, source: &str) -> Result<(), Box<dyn Error>> {
    let framing =
        discover_reconstructed_framing_with_limits(source, report, ProtocolLimits::default())?;
    let expected = [
        (1, 4, Direction::FirstToSecond, b"old".as_slice()),
        (3, 8, Direction::FirstToSecond, b"bee".as_slice()),
        (5, 12, Direction::FirstToSecond, b"see".as_slice()),
        (5, 14, Direction::SecondToFirst, b"back".as_slice()),
        (6, 7, Direction::FirstToSecond, b"new".as_slice()),
        (9, 13, Direction::FirstToSecond, b"two".as_slice()),
        (10, 11, Direction::FirstToSecond, b"end".as_slice()),
    ];
    assert_eq!(framing.runs.len(), expected.len());
    for (run, (session, packet, direction, bytes)) in framing.runs.iter().zip(expected) {
        let stream = framing
            .streams
            .get(run.stream_index)
            .ok_or("missing stream")?;
        assert_eq!(stream.context.source, source);
        assert_eq!(stream.context.session, session);
        assert_eq!(stream.context.direction, direction);
        assert_eq!(run.bytes, bytes);
        // Check that each output byte maps to its original capture record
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
                length: bytes.len(),
            }]
        );
    }
    Ok(())
}

#[test]
fn reused_tuple_at_limit() -> Result<(), Box<dyn Error>> {
    let mut engine = Reconstructor::with_limits(Limits {
        sessions: 1,
        ..Limits::default()
    })?;
    let packets = [
        (A, 100, 0x02, b"".as_slice()),
        (A, 100, 0x02, b"".as_slice()),
        (A, 101, 0x18, b"old".as_slice()),
        (A, 200, 0x02, b"".as_slice()),
        (A, 201, 0x18, b"new".as_slice()),
        (B, 500, 0x02, b"".as_slice()),
    ];
    for (index, (ports, sequence, flags, payload)) in packets.into_iter().enumerate() {
        assert!(engine.observe(
            u32::try_from(index + 1)?,
            &tcp_ports(false, ports, sequence, flags, payload)?,
        )?);
    }
    let report = engine.finish()?;
    assert!(!report.complete);
    assert_eq!(report.omitted_tcp_records, 3);
    assert_eq!(report.sessions.len(), 1);
    let session = report.sessions.first().ok_or("missing retained session")?;
    assert!(session.generation_ambiguous);
    assert_eq!(session.first_packet, 1);
    assert_eq!(
        session
            .directions
            .first()
            .map(|stream| stream.packets.as_slice()),
        Some([1, 2, 3].as_slice())
    );
    Ok(())
}

#[test]
fn other_tuple_at_limit() -> Result<(), Box<dyn Error>> {
    let mut engine = Reconstructor::with_limits(Limits {
        sessions: 1,
        ..Limits::default()
    })?;
    engine.observe(1, &tcp_ports(false, A, 100, 0x02, b"")?)?;
    engine.observe(2, &tcp_ports(false, B, 500, 0x02, b"")?)?;
    // Once any generation is omitted, later TCP records cannot be assigned
    engine.observe(3, &tcp_ports(false, A, 200, 0x02, b"")?)?;
    let report = engine.finish()?;
    assert!(!report.complete);
    assert_eq!(report.omitted_tcp_records, 2);
    assert_eq!(report.sessions.len(), 1);
    let session = report.sessions.first().ok_or("missing retained session")?;
    assert!(!session.generation_ambiguous);
    assert_eq!(
        session
            .directions
            .first()
            .map(|stream| stream.packets.as_slice()),
        Some([1].as_slice())
    );
    Ok(())
}

#[test]
#[ignore = "manual timing contract for repeated TCP tuple generations"]
fn many_generations() -> Result<(), Box<dyn Error>> {
    const GENERATIONS: u32 = 25_000;
    let mut engine = Reconstructor::with_limits(Limits {
        units: usize::try_from(GENERATIONS)?,
        sessions: usize::try_from(GENERATIONS)?,
        ..Limits::default()
    })?;
    for record in 1..=GENERATIONS {
        assert!(engine.observe(record, &tcp_ports(false, A, record, 0x02, b"")?)?);
    }

    let start = Instant::now();
    let report = engine.finish()?;
    eprintln!("{GENERATIONS} generations: {:?}", start.elapsed());
    assert!(report.complete);
    assert_eq!(report.omitted_tcp_records, 0);
    assert_eq!(report.sessions.len(), usize::try_from(GENERATIONS)?);
    for (record, session) in (1..=GENERATIONS).zip(&report.sessions) {
        assert_eq!(session.first_packet, record);
        assert!(session.generation_ambiguous);
        assert_eq!(
            session
                .directions
                .first()
                .map(|stream| stream.packets.as_slice()),
            Some([record].as_slice())
        );
    }
    Ok(())
}
