use super::{frames, support::capture};
use l2_workbench::{
    evidence::{Case, ReceiptVerificationLimits, SourceRange, verify_index_flow_selection},
    investigation::BuildResult,
    reconstruction::Limits,
    sha256,
    store::{Options, Store},
};
use std::{error::Error, hint::black_box, io::Cursor, time::Instant};

const RECORDS: usize = 10_000;

#[test]
#[ignore = "manual performance contract"]
fn flow_perf() -> Result<(), Box<dyn Error>> {
    let name = std::env::var("L2_FLOW_BENCH_CASE").unwrap_or_else(|_| "small".to_owned());
    let iterations = std::env::var("L2_FLOW_BENCH_ITERS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(1);
    if iterations == 0 {
        return Err("benchmark requires at least one iteration".into());
    }
    let fixture = fixture(&name)?;
    let expected = investigate(&fixture)?;
    let digest = validate(&fixture, &expected)?;

    let started = Instant::now();
    for _ in 0..iterations {
        black_box(investigate(black_box(&fixture))?);
    }
    let elapsed = started.elapsed();
    println!(
        "case={name} iterations={iterations} source_records={} selected={} retained={} complete={} case_sha256={digest} investigation_ns={}",
        fixture.source_records,
        fixture.selected,
        fixture.expected_packets.len(),
        expected.complete,
        elapsed.as_nanos()
    );
    Ok(())
}

struct Fixture {
    _directory: tempfile::TempDir,
    store: Store,
    source: String,
    source_records: usize,
    selected: u64,
    expected_packets: Vec<u32>,
    frame_length: usize,
    flows: Vec<i64>,
    limits: Limits,
}

fn fixture(name: &str) -> Result<Fixture, Box<dyn Error>> {
    let (count, dense_records, multi) = match name {
        "small" => (16, 0, false),
        "sparse" => (RECORDS, 0, false),
        "below_half" => (RECORDS, RECORDS / 2 - 1, false),
        "above_half" => (RECORDS, RECORDS / 2 + 1, false),
        "dense" => (RECORDS, RECORDS, false),
        "dense_full" => (512, 512, false),
        "multi" => (RECORDS, 0, true),
        _ => return Err(format!("unknown flow benchmark case: {name}").into()),
    };
    let frames = benchmark_frames(count, dense_records)?;
    let frame_length = frames
        .first()
        .ok_or("benchmark frame missing")?
        .bytes()
        .len();
    let directory = tempfile::tempdir()?;
    let mut store = Store::create(directory.path(), Options::default())?;
    let source = store.ingest("flow-perf.pcap", Cursor::new(capture(&frames)?))?;
    let first = store
        .packet(&source.source_id, 1)?
        .flow
        .ok_or("benchmark flow missing")?;
    let (flows, selected, expected_packets, limits) = if multi {
        let last = store
            .packet(&source.source_id, u32::try_from(count)?)?
            .flow
            .ok_or("last benchmark flow missing")?;
        (
            vec![last, first],
            2,
            vec![1, u32::try_from(count)?],
            Limits::default(),
        )
    } else if dense_records > 0 {
        let full = name == "dense_full";
        (
            vec![first],
            u64::try_from(dense_records)?,
            if full {
                (1..=u32::try_from(count)?).collect()
            } else {
                vec![1]
            },
            if full {
                Limits::default()
            } else {
                Limits {
                    frames: 1,
                    ..Limits::default()
                }
            },
        )
    } else {
        (vec![first], 1, vec![1], Limits::default())
    };
    Ok(Fixture {
        _directory: directory,
        store,
        source: source.source_id,
        source_records: count,
        selected,
        expected_packets,
        frame_length,
        flows,
        limits,
    })
}

fn benchmark_frames(
    count: usize,
    dense_records: usize,
) -> Result<Vec<l2_capture::CapturedFrame>, Box<dyn Error>> {
    (0..count)
        .map(|index| {
            let port = if index < dense_records {
                40_000
            } else {
                10_000 + u16::try_from(index)?
            };
            frames::tcp_ports(false, (port, 80), u32::try_from(index)?, 0x10, b"x")
        })
        .collect()
}

fn investigate(fixture: &Fixture) -> Result<BuildResult, Box<dyn Error>> {
    fixture
        .store
        .investigate_flows(&fixture.flows, fixture.limits)
}

fn validate(fixture: &Fixture, result: &BuildResult) -> Result<String, Box<dyn Error>> {
    let json = result.case.to_json()?;
    let case = Case::from_json(&json)?;
    case.validate()?;
    let selection = case
        .nodes()
        .iter()
        .find(|node| node.kind == "index_flow_selection")
        .ok_or("flow selection missing")?;
    let receipt =
        verify_index_flow_selection(&case, selection.id, ReceiptVerificationLimits::default())?;
    assert!(receipt.verified);
    assert_eq!(receipt.source_id, fixture.source);
    assert_eq!(receipt.flow_count, u64::try_from(fixture.flows.len())?);
    assert_eq!(receipt.selected_records, fixture.selected);
    assert_eq!(
        receipt.retained_input_records,
        u64::try_from(fixture.expected_packets.len())?
    );
    assert_eq!(
        receipt.omitted_records,
        fixture.selected - receipt.retained_input_records
    );
    assert_eq!(result.complete, receipt.omitted_records == 0);

    let ranges = case
        .nodes()
        .iter()
        .filter(|node| node.kind == "packet")
        .flat_map(|node| node.ranges.iter().cloned())
        .collect::<Vec<_>>();
    let expected = fixture
        .expected_packets
        .iter()
        .map(|&packet| {
            Ok(SourceRange {
                source: fixture.source.clone(),
                packet: Some(u64::from(packet)),
                offset: 40 + u64::from(packet - 1) * (16 + u64::try_from(fixture.frame_length)?),
                length: u64::try_from(fixture.frame_length)?,
            })
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    assert_eq!(ranges, expected);
    Ok(sha256(&json))
}
