use super::{frames, support::capture};
use l2_workbench::{
    evidence::{Case, ReceiptVerificationLimits, SourceRange, verify_index_flow_selection},
    investigation::BuildResult,
    reconstruction::Limits,
    sha256,
    store::{FlowCohortCoverage, Options, Store},
};
use std::{error::Error, hint::black_box, io::Cursor, time::Instant};

const RECORDS: usize = 10_000;
const DENSITIES: [usize; 6] = [64, 32, 16, 8, 4, 2];

#[test]
#[ignore = "manual performance contract"]
fn flow_perf() -> Result<(), Box<dyn Error>> {
    let name = std::env::var("L2_FLOW_BENCH_CASE").unwrap_or_else(|_| "small".to_owned());
    let iterations = iterations("L2_FLOW_BENCH_ITERS")?;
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

fn iterations(variable: &str) -> Result<usize, Box<dyn Error>> {
    let value = std::env::var(variable)
        .ok()
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(1);
    if value == 0 {
        return Err("benchmark requires at least one iteration".into());
    }
    Ok(value)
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

type GroupPackets = Vec<(u32, i64)>;
type PrefixPackets = Vec<Vec<u32>>;

fn pair_frame(
    group: usize,
    side: u16,
    record: usize,
) -> Result<l2_capture::CapturedFrame, Box<dyn Error>> {
    let [high, low] = u16::try_from(group)?.to_be_bytes();
    let sequence = u32::try_from(record)?;
    let frame = frames::tcp_ports(false, (40_000 + side, 80), sequence, 0x10, b"x")?;
    let mut bytes = frame.bytes().to_vec();
    bytes
        .get_mut(26..34)
        .ok_or("IPv4 addresses missing")?
        .copy_from_slice(&[10, high, low, 1, 10, high, low, 2]);
    Ok(l2_capture::CapturedFrame::new(
        bytes,
        frame.metadata().clone(),
    )?)
}

fn direct_pair(packets: &GroupPackets) -> Result<[i64; 2], Box<dyn Error>> {
    // Reverse capture order to exercise the direct selection contract
    Ok([
        packets.last().ok_or("pair packet missing")?.1,
        packets.first().ok_or("pair packet missing")?.1,
    ])
}

fn pair_fixture(
    groups: usize,
    filler: usize,
    repeats: usize,
) -> Result<(Fixture, Vec<GroupPackets>), Box<dyn Error>> {
    let mut frames = Vec::new();
    for side in 0..2 {
        for group in 0..groups {
            for record in 0..repeats {
                frames.push(pair_frame(group, side, record)?);
            }
        }
        // Single-flow pairs separate the two selected waves in source order
        if side == 0 {
            for group in groups..groups + filler {
                frames.push(pair_frame(group, 0, 0)?);
            }
        }
    }
    let frame_length = frames.first().ok_or("pair frame missing")?.bytes().len();
    let directory = tempfile::tempdir()?;
    let mut store = Store::create(directory.path(), Options::default())?;
    let source = store
        .ingest("pair-perf.pcap", Cursor::new(capture(&frames)?))?
        .source_id;
    let mut maps = Vec::new();
    for group in 0..groups {
        let first = group * repeats + 1;
        let second = groups * repeats + filler + first;
        let mut packets = Vec::new();
        for start in [first, second] {
            let flow = store
                .packet(&source, u32::try_from(start)?)?
                .flow
                .ok_or("pair flow missing")?;
            for number in start..start + repeats {
                packets.push((u32::try_from(number)?, flow));
            }
        }
        maps.push(packets);
    }
    let first = maps.first().ok_or("pair group missing")?;
    let fixture = Fixture {
        _directory: directory,
        store,
        source,
        source_records: frames.len(),
        selected: u64::try_from(first.len())?,
        expected_packets: first.iter().map(|(number, _)| *number).collect(),
        frame_length,
        flows: direct_pair(first)?.to_vec(),
        limits: Limits::default(),
    };
    Ok((fixture, maps))
}

fn cohort_hashes(fixture: &Fixture, maps: &[GroupPackets]) -> Result<Vec<String>, Box<dyn Error>> {
    let mut hashes = Vec::new();
    let coverage = fixture
        .store
        .visit_ip_pair_cohort_analyses(Limits::default(), |analysis| {
            let expected = maps.get(hashes.len()).ok_or("extra pair group")?;
            let first = expected.first().ok_or("first pair packet missing")?.1;
            let last = expected.last().ok_or("last pair packet missing")?.1;
            assert_eq!(
                analysis
                    .member_flows
                    .iter()
                    .map(|flow| flow.id)
                    .collect::<Vec<_>>(),
                [first, last]
            );
            assert_eq!(&analysis.packet_flow_ids, expected);
            assert!(analysis.result.complete && !analysis.split);
            let case = &analysis.result.case;
            let candidates = case
                .nodes()
                .iter()
                .filter(|node| node.kind == "tcp_episode")
                .count();
            assert_eq!(candidates, 2);
            hashes.push(sha256(&case.to_json()?));
            Ok(())
        })?;
    let groups = u64::try_from(maps.len())?;
    let records = u64::try_from(maps.iter().map(Vec::len).sum::<usize>())?;
    assert_eq!(
        coverage,
        FlowCohortCoverage {
            multi_flow_groups: groups,
            complete_groups: groups,
            analysis_chunks: groups,
            complete_chunks: groups,
            reanalyzed_flows: groups * 2,
            selected_records: records,
            retained_records: records,
            ..FlowCohortCoverage::default()
        }
    );
    assert_eq!(hashes.len(), maps.len());
    Ok(hashes)
}

#[test]
fn cohort_contract() -> Result<(), Box<dyn Error>> {
    let (fixture, maps) = pair_fixture(3, 26, 1)?;
    assert_eq!(fixture.store.inventory()?.flows, 32);
    assert_eq!(
        validate(&fixture, &investigate(&fixture)?)?,
        "725a941b1ffc3d7a2d87031dbf5098013f8b2db81732a005c1ee970f454c0349"
    );
    assert_eq!(
        cohort_hashes(&fixture, &maps)?,
        [
            "5471a4e3d6b37c78ec3ae8dc976be4fa07ff9cd71b4c947e22064ccfe609f17c",
            "fe84f3fb4ddc4976e55273b9761532b640af9b7f2d0788f6424df540f5a3a4ac",
            "4c13a8a3e214d18d358eb879f0a7b4a554d3abd0432a6c187fea520aa6db3e43",
        ]
    );
    let (fixture, maps) = pair_fixture(1, 0, 4)?;
    assert_eq!(
        validate(&fixture, &investigate(&fixture)?)?,
        "b7172f81c8e14d6689452da0253ab2923850530b2a8b2735efe353c45743a29a"
    );
    assert_eq!(
        cohort_hashes(&fixture, &maps)?,
        ["157c36a83e09acbcbaa401b8c21467ed0cf458b8df47dc3860b726217a5c2c15"]
    );
    Ok(())
}

#[test]
fn density_full_contract() -> Result<(), Box<dyn Error>> {
    let (mut fixture, maps) = prefix_fixture(128)?;
    assert_eq!(maps.first().ok_or("first density missing")?, &[1, 2]);
    assert_eq!(
        maps.get(2).ok_or("cutoff density missing")?,
        &[5, 6, 15, 16, 17, 18, 19, 20]
    );
    assert_eq!(
        maps.get(3).ok_or("dense selection missing")?,
        &[7, 8, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34]
    );
    for packets in &maps {
        select_prefix_group(&mut fixture, packets)?;
        let result = investigate(&fixture)?;
        assert!(result.complete);
        validate(&fixture, &result)?;
    }
    Ok(())
}

#[test]
#[ignore = "manual performance contract"]
fn cohort_perf() -> Result<(), Box<dyn Error>> {
    let name = std::env::var("L2_PAIR_BENCH_CASE").unwrap_or_else(|_| "sparse_many".to_owned());
    let iterations = iterations("L2_PAIR_BENCH_ITERS")?;
    let (fixture, maps) = match name.as_str() {
        "sparse_many" | "sparse_direct" => pair_fixture(64, RECORDS - 128, 1)?,
        "dense" | "dense_direct" => pair_fixture(1, 0, 128)?,
        _ => return Err(format!("unknown pair benchmark case: {name}").into()),
    };
    let direct_hash = validate(&fixture, &investigate(&fixture)?)?;
    let cohort_hash = sha256(&serde_json::to_vec(&cohort_hashes(&fixture, &maps)?)?);
    let direct_groups = maps
        .iter()
        .map(direct_pair)
        .collect::<Result<Vec<_>, _>>()?;
    let operation = if name.ends_with("_direct") {
        "investigate_flows"
    } else {
        "visit_ip_pair_cohort_analyses"
    };
    let started = Instant::now();
    for _ in 0..iterations {
        if operation == "visit_ip_pair_cohort_analyses" {
            black_box(fixture.store.visit_ip_pair_cohort_analyses(
                Limits::default(),
                |analysis| {
                    black_box(analysis);
                    Ok(())
                },
            )?);
        } else {
            for flows in &direct_groups {
                black_box(
                    fixture
                        .store
                        .investigate_flows(black_box(flows), fixture.limits)?,
                );
            }
        }
    }
    let elapsed = started.elapsed();
    println!(
        "case={name} operation={operation} iterations={iterations} source_records={} source_flows={} groups={} selected_per_group={} direct_case_sha256={direct_hash} cohort_cases_sha256={cohort_hash} elapsed_ns={}",
        fixture.source_records,
        fixture.store.inventory()?.flows,
        maps.len(),
        fixture.selected,
        elapsed.as_nanos()
    );
    Ok(())
}

fn prefix_fixture(count: usize) -> Result<(Fixture, PrefixPackets), Box<dyn Error>> {
    let mut pairs = Vec::new();
    // Give each group its own two flows
    for group in 0..DENSITIES.len() {
        let port = 40_000 + u16::try_from(group * 2)?;
        pairs.push((
            frames::tcp_ports(false, (port, 80), 0, 0x10, b"x")?,
            frames::tcp_ports(false, (port + 1, 80), 0, 0x10, b"x")?,
        ));
    }
    // Keep the first two records of every selection near the start of the capture
    let mut frames = Vec::with_capacity(count);
    let mut packets = Vec::with_capacity(DENSITIES.len());
    for (first, second) in &pairs {
        let first_number = u32::try_from(frames.len() + 1)?;
        frames.extend([first.clone(), second.clone()]);
        packets.push(vec![first_number, first_number + 1]);
    }
    // Add records until each pair reaches its share of the capture
    for (group, (divisor, (first, second))) in DENSITIES.into_iter().zip(&pairs).enumerate() {
        for record in 0..count / divisor - 2 {
            packets
                .get_mut(group)
                .ok_or("prefix packet group missing")?
                .push(u32::try_from(frames.len() + 1)?);
            frames.push(if record % 2 == 0 {
                first.clone()
            } else {
                second.clone()
            });
        }
    }
    // Fill the rest with a separate flow to keep the selected shares fixed
    let filler = frames::tcp_ports(false, (41_000, 80), 0, 0x10, b"x")?;
    frames.resize(count, filler);
    let frame_length = frames.first().ok_or("prefix frame missing")?.bytes().len();
    let directory = tempfile::tempdir()?;
    let mut store = Store::create(directory.path(), Options::default())?;
    let source = store
        .ingest("prefix-perf.pcap", Cursor::new(capture(&frames)?))?
        .source_id;
    let fixture = Fixture {
        _directory: directory,
        store,
        source,
        source_records: count,
        selected: 0,
        expected_packets: Vec::new(),
        frame_length,
        flows: Vec::new(),
        limits: Limits::default(),
    };
    Ok((fixture, packets))
}

fn select_prefix_group(fixture: &mut Fixture, packets: &[u32]) -> Result<(), Box<dyn Error>> {
    // Every group starts with one packet from each of its two flows
    fixture.flows = packets
        .get(..2)
        .ok_or("prefix flow packets missing")?
        .iter()
        .map(|&number| {
            fixture
                .store
                .packet(&fixture.source, number)?
                .flow
                .ok_or_else(|| "prefix flow missing".into())
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    fixture.selected = u64::try_from(packets.len())?;
    fixture.expected_packets = packets.to_vec();
    Ok(())
}

#[test]
#[ignore = "manual performance contract"]
fn cohort_prefix_perf() -> Result<(), Box<dyn Error>> {
    let count = std::env::var("L2_PREFIX_RECORDS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(65_536);
    if count < 128 || count % 64 != 0 {
        return Err("prefix benchmark requires at least 128 records divisible by 64".into());
    }
    let iterations = iterations("L2_PAIR_BENCH_ITERS")?;
    let (mut fixture, packets) = prefix_fixture(count)?;
    for (mode, limits) in [
        (
            "frames",
            Limits {
                frames: 1,
                ..Limits::default()
            },
        ),
        (
            "bytes",
            Limits {
                bytes: fixture.frame_length,
                ..Limits::default()
            },
        ),
    ] {
        fixture.limits = limits;
        for (divisor, group) in DENSITIES.into_iter().zip(&packets) {
            select_prefix_group(&mut fixture, group)?;
            fixture.expected_packets.truncate(1);
            let hash = validate(&fixture, &investigate(&fixture)?)?;
            let started = Instant::now();
            for _ in 0..iterations {
                black_box(investigate(black_box(&fixture))?);
            }
            println!(
                "case=prefix_{mode}_1_{divisor} iterations={iterations} source_records={count} selected={} case_sha256={hash} elapsed_ns={}",
                fixture.selected,
                started.elapsed().as_nanos()
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "manual performance contract"]
fn cohort_density_perf() -> Result<(), Box<dyn Error>> {
    let count = std::env::var("L2_DENSITY_RECORDS")
        .ok()
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(1_024);
    if count < 128 || count % 64 != 0 {
        return Err("density benchmark requires at least 128 records divisible by 64".into());
    }
    let iterations = iterations("L2_PAIR_BENCH_ITERS")?;
    let (mut fixture, packets) = prefix_fixture(count)?;
    // The source-sized byte budget proves every selection fits the indexed path
    let source_bytes = fixture
        .frame_length
        .checked_add(16)
        .and_then(|length| length.checked_mul(count))
        .and_then(|length| length.checked_add(24))
        .ok_or("density capture length overflow")?;
    fixture.limits = Limits {
        frames: u64::try_from(count)?,
        bytes: source_bytes,
        units: count,
        range_observations: count,
        ..Limits::default()
    };
    for (divisor, group) in DENSITIES.into_iter().zip(&packets) {
        select_prefix_group(&mut fixture, group)?;
        let expected = investigate(&fixture)?;
        let hash = validate(&fixture, &expected)?;
        let started = Instant::now();
        for _ in 0..iterations {
            black_box(investigate(black_box(&fixture))?);
        }
        println!(
            "case=density_full_1_{divisor} iterations={iterations} source_records={count} selected={} retained={} complete={} case_sha256={hash} elapsed_ns={}",
            fixture.selected,
            fixture.expected_packets.len(),
            expected.complete,
            started.elapsed().as_nanos()
        );
    }
    Ok(())
}
