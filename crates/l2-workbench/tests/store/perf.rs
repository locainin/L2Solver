use super::{TestResult, flow_id, frames, ingest_frames, temp_store, verify_selection};
use l2_workbench::{
    evidence::{Case, SourceRange},
    investigation::BuildResult,
    reconstruction::Limits,
    sha256,
    store::{FlowCohortCoverage, Store},
};
use std::{error::Error, hint::black_box, time::Instant};

const RECORDS: usize = 10_000;
const DENSITIES: [usize; 6] = [64, 32, 16, 8, 4, 2];

type GroupPackets = Vec<(u32, i64)>;

fn env_usize(variable: &str, default: usize) -> Result<usize, Box<dyn Error>> {
    Ok(std::env::var(variable)
        .ok()
        .map(|v| v.parse())
        .transpose()?
        .unwrap_or(default))
}

fn iterations(variable: &str) -> Result<usize, Box<dyn Error>> {
    let value = env_usize(variable, 1)?;
    if value == 0 {
        return Err("benchmark requires at least one iteration".into());
    }
    Ok(value)
}

fn density_count(variable: &str, default: usize) -> Result<usize, Box<dyn Error>> {
    let count = env_usize(variable, default)?;
    if count < 128 || count % 64 != 0 {
        return Err("benchmark requires at least 128 records divisible by 64".into());
    }
    Ok(count)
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

impl Fixture {
    fn investigate(&self) -> Result<BuildResult, Box<dyn Error>> {
        self.store.investigate_flows(&self.flows, self.limits)
    }

    fn validate(&self, result: &BuildResult) -> Result<String, Box<dyn Error>> {
        let json = result.case.to_json()?;
        let case = Case::from_json(&json)?;
        case.validate()?;
        let (_, receipt) = verify_selection(&case)?;
        assert!(receipt.verified);
        assert_eq!(receipt.source_id, self.source);
        assert_eq!(receipt.flow_count, u64::try_from(self.flows.len())?);
        assert_eq!(receipt.selected_records, self.selected);
        assert_eq!(
            receipt.retained_input_records,
            u64::try_from(self.expected_packets.len())?
        );
        assert_eq!(
            receipt.omitted_records,
            self.selected - receipt.retained_input_records
        );
        assert_eq!(result.complete, receipt.omitted_records == 0);

        let ranges: Vec<_> = case
            .nodes()
            .iter()
            .filter(|n| n.kind == "packet")
            .flat_map(|n| n.ranges.iter().cloned())
            .collect();
        let frame_len = u64::try_from(self.frame_length)?;
        let expected: Vec<_> = self
            .expected_packets
            .iter()
            .map(|&packet| SourceRange {
                source: self.source.clone(),
                packet: Some(u64::from(packet)),
                offset: 40 + u64::from(packet - 1) * (16 + frame_len),
                length: frame_len,
            })
            .collect();
        assert_eq!(ranges, expected);
        Ok(sha256(&json))
    }

    fn select_prefix(&mut self, packets: &[u32]) -> TestResult {
        self.flows = packets
            .get(..2)
            .ok_or("prefix flow packets missing")?
            .iter()
            .map(|&n| flow_id(&self.store, &self.source, n))
            .collect::<Result<_, _>>()?;
        self.selected = u64::try_from(packets.len())?;
        self.expected_packets = packets.to_vec();
        Ok(())
    }
}

fn fixture(name: &str) -> Result<Fixture, Box<dyn Error>> {
    let (count, dense, multi) = match name {
        "small" => (16, 0, false),
        "sparse" => (RECORDS, 0, false),
        "below_half" => (RECORDS, RECORDS / 2 - 1, false),
        "above_half" => (RECORDS, RECORDS / 2 + 1, false),
        "dense" => (RECORDS, RECORDS, false),
        "dense_full" => (512, 512, false),
        "multi" => (RECORDS, 0, true),
        _ => return Err(format!("unknown flow benchmark case: {name}").into()),
    };
    let pkts = (0..count)
        .map(|i| {
            let port = if i < dense {
                40_000
            } else {
                10_000 + u16::try_from(i)?
            };
            frames::tcp_ports(false, (port, 80), u32::try_from(i)?, 0x10, b"x")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let frame_length = pkts.first().ok_or("benchmark frame missing")?.bytes().len();
    let (directory, mut store) = temp_store()?;
    let source = ingest_frames(&mut store, "flow-perf.pcap", &pkts)?.source_id;
    let first = flow_id(&store, &source, 1)?;
    let (flows, selected, expected_packets, limits) = if multi {
        let last = flow_id(&store, &source, u32::try_from(count)?)?;
        (
            vec![last, first],
            2,
            vec![1, u32::try_from(count)?],
            Limits::default(),
        )
    } else if dense > 0 {
        let full = name == "dense_full";
        let expected = if full {
            (1..=u32::try_from(count)?).collect()
        } else {
            vec![1]
        };
        let limits = if full {
            Limits::default()
        } else {
            Limits {
                frames: 1,
                ..Limits::default()
            }
        };
        (vec![first], u64::try_from(dense)?, expected, limits)
    } else {
        (vec![first], 1, vec![1], Limits::default())
    };
    Ok(Fixture {
        _directory: directory,
        store,
        source,
        source_records: count,
        selected,
        expected_packets,
        frame_length,
        flows,
        limits,
    })
}

fn pair_frame(
    group: usize,
    side: u16,
    record: usize,
) -> Result<l2_capture::CapturedFrame, Box<dyn Error>> {
    let [high, low] = u16::try_from(group)?.to_be_bytes();
    let frame = frames::tcp_ports(
        false,
        (40_000 + side, 80),
        u32::try_from(record)?,
        0x10,
        b"x",
    )?;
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
    let mut pkts = Vec::new();
    for side in 0..2 {
        for group in 0..groups {
            for record in 0..repeats {
                pkts.push(pair_frame(group, side, record)?);
            }
        }
        if side == 0 {
            for group in groups..groups + filler {
                pkts.push(pair_frame(group, 0, 0)?);
            }
        }
    }
    let frame_length = pkts.first().ok_or("pair frame missing")?.bytes().len();
    let (directory, mut store) = temp_store()?;
    let source = ingest_frames(&mut store, "pair-perf.pcap", &pkts)?.source_id;
    let mut maps = Vec::new();
    for group in 0..groups {
        let first = group * repeats + 1;
        let second = groups * repeats + filler + first;
        let mut packets = Vec::new();
        for start in [first, second] {
            let flow = flow_id(&store, &source, u32::try_from(start)?)?;
            for number in start..start + repeats {
                packets.push((u32::try_from(number)?, flow));
            }
        }
        maps.push(packets);
    }
    let first = maps.first().ok_or("pair group missing")?;
    Ok((
        Fixture {
            _directory: directory,
            store,
            source,
            source_records: pkts.len(),
            selected: u64::try_from(first.len())?,
            expected_packets: first.iter().map(|(n, _)| *n).collect(),
            frame_length,
            flows: direct_pair(first)?.to_vec(),
            limits: Limits::default(),
        },
        maps,
    ))
}

fn cohort_hashes(fixture: &Fixture, maps: &[GroupPackets]) -> Result<Vec<String>, Box<dyn Error>> {
    let mut hashes = Vec::new();
    let coverage = fixture
        .store
        .visit_ip_pair_cohort_analyses(Limits::default(), |analysis| {
            let expected = maps.get(hashes.len()).ok_or("extra pair group")?;
            let first = expected.first().ok_or("first pair packet missing")?.1;
            let last = expected.last().ok_or("last pair packet missing")?.1;
            let ids: Vec<_> = analysis.member_flows.iter().map(|f| f.id).collect();
            assert_eq!(ids, [first, last]);
            assert_eq!(&analysis.packet_flow_ids, expected);
            assert!(analysis.result.complete && !analysis.split);
            let case = &analysis.result.case;
            assert_eq!(
                case.nodes()
                    .iter()
                    .filter(|n| n.kind == "tcp_episode")
                    .count(),
                2
            );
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

type PrefixFixture = (Fixture, Vec<Vec<u32>>);

fn prefix_fixture(count: usize) -> Result<PrefixFixture, Box<dyn Error>> {
    let pairs: Vec<_> = (0..DENSITIES.len())
        .map(|g| {
            let port = 40_000 + u16::try_from(g * 2)?;
            Ok((
                frames::tcp_ports(false, (port, 80), 0, 0x10, b"x")?,
                frames::tcp_ports(false, (port + 1, 80), 0, 0x10, b"x")?,
            ))
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    let mut pkts = Vec::with_capacity(count);
    let mut packets = Vec::with_capacity(DENSITIES.len());
    for (first, second) in &pairs {
        let n = u32::try_from(pkts.len() + 1)?;
        pkts.extend([first.clone(), second.clone()]);
        packets.push(vec![n, n + 1]);
    }
    for (g, (divisor, (first, second))) in DENSITIES.into_iter().zip(&pairs).enumerate() {
        for record in 0..count / divisor - 2 {
            packets
                .get_mut(g)
                .ok_or("prefix group missing")?
                .push(u32::try_from(pkts.len() + 1)?);
            pkts.push(if record % 2 == 0 {
                first.clone()
            } else {
                second.clone()
            });
        }
    }
    pkts.resize(
        count,
        frames::tcp_ports(false, (41_000, 80), 0, 0x10, b"x")?,
    );
    let frame_length = pkts.first().ok_or("prefix frame missing")?.bytes().len();
    let (directory, mut store) = temp_store()?;
    let source = ingest_frames(&mut store, "prefix-perf.pcap", &pkts)?.source_id;
    Ok((
        Fixture {
            _directory: directory,
            store,
            source,
            source_records: count,
            selected: 0,
            expected_packets: Vec::new(),
            frame_length,
            flows: Vec::new(),
            limits: Limits::default(),
        },
        packets,
    ))
}

#[test]
fn cohort_contract() -> TestResult {
    let (f1, m1) = pair_fixture(3, 26, 1)?;
    assert_eq!(f1.store.inventory()?.flows, 32);
    assert_eq!(
        f1.validate(&f1.investigate()?)?,
        "725a941b1ffc3d7a2d87031dbf5098013f8b2db81732a005c1ee970f454c0349"
    );
    assert_eq!(
        cohort_hashes(&f1, &m1)?,
        [
            "5471a4e3d6b37c78ec3ae8dc976be4fa07ff9cd71b4c947e22064ccfe609f17c",
            "fe84f3fb4ddc4976e55273b9761532b640af9b7f2d0788f6424df540f5a3a4ac",
            "4c13a8a3e214d18d358eb879f0a7b4a554d3abd0432a6c187fea520aa6db3e43",
        ]
    );
    let (f2, m2) = pair_fixture(1, 0, 4)?;
    assert_eq!(
        f2.validate(&f2.investigate()?)?,
        "b7172f81c8e14d6689452da0253ab2923850530b2a8b2735efe353c45743a29a"
    );
    assert_eq!(
        cohort_hashes(&f2, &m2)?,
        ["157c36a83e09acbcbaa401b8c21467ed0cf458b8df47dc3860b726217a5c2c15"]
    );
    Ok(())
}

#[test]
fn density_full_contract() -> TestResult {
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
        fixture.select_prefix(packets)?;
        let result = fixture.investigate()?;
        assert!(result.complete);
        fixture.validate(&result)?;
    }
    Ok(())
}

#[test]
#[ignore = "manual performance contract"]
fn flow_perf() -> TestResult {
    let name = std::env::var("L2_FLOW_BENCH_CASE").unwrap_or_else(|_| "small".to_owned());
    let iterations = iterations("L2_FLOW_BENCH_ITERS")?;
    let fixture = fixture(&name)?;
    let expected = fixture.investigate()?;
    let digest = fixture.validate(&expected)?;
    let started = Instant::now();
    for _ in 0..iterations {
        black_box(black_box(&fixture).investigate()?);
    }
    println!(
        "case={name} iterations={iterations} source_records={} selected={} retained={} complete={} case_sha256={digest} investigation_ns={}",
        fixture.source_records,
        fixture.selected,
        fixture.expected_packets.len(),
        expected.complete,
        started.elapsed().as_nanos()
    );
    Ok(())
}

#[test]
#[ignore = "manual performance contract"]
fn cohort_perf() -> TestResult {
    let name = std::env::var("L2_PAIR_BENCH_CASE").unwrap_or_else(|_| "sparse_many".to_owned());
    let iterations = iterations("L2_PAIR_BENCH_ITERS")?;
    let (fixture, maps) = match name.as_str() {
        "sparse_many" | "sparse_direct" => pair_fixture(64, RECORDS - 128, 1)?,
        "dense" | "dense_direct" => pair_fixture(1, 0, 128)?,
        _ => return Err(format!("unknown pair benchmark case: {name}").into()),
    };
    let direct_hash = fixture.validate(&fixture.investigate()?)?;
    let cohort_hash = sha256(&serde_json::to_vec(&cohort_hashes(&fixture, &maps)?)?);
    let direct_groups: Vec<_> = maps.iter().map(direct_pair).collect::<Result<_, _>>()?;
    let direct = name.ends_with("_direct");
    let operation = if direct {
        "investigate_flows"
    } else {
        "visit_ip_pair_cohort_analyses"
    };
    let started = Instant::now();
    for _ in 0..iterations {
        if direct {
            for flows in &direct_groups {
                black_box(
                    fixture
                        .store
                        .investigate_flows(black_box(flows), fixture.limits)?,
                );
            }
        } else {
            black_box(
                fixture
                    .store
                    .visit_ip_pair_cohort_analyses(Limits::default(), |a| {
                        black_box(a);
                        Ok(())
                    })?,
            );
        }
    }
    println!(
        "case={name} operation={operation} iterations={iterations} source_records={} source_flows={} groups={} selected_per_group={} direct_case_sha256={direct_hash} cohort_cases_sha256={cohort_hash} elapsed_ns={}",
        fixture.source_records,
        fixture.store.inventory()?.flows,
        maps.len(),
        fixture.selected,
        started.elapsed().as_nanos()
    );
    Ok(())
}

#[test]
#[ignore = "manual performance contract"]
fn cohort_prefix_perf() -> TestResult {
    let count = density_count("L2_PREFIX_RECORDS", 65_536)?;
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
            fixture.select_prefix(group)?;
            fixture.expected_packets.truncate(1);
            let hash = fixture.validate(&fixture.investigate()?)?;
            let started = Instant::now();
            for _ in 0..iterations {
                black_box(black_box(&fixture).investigate()?);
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
fn cohort_density_perf() -> TestResult {
    let count = density_count("L2_DENSITY_RECORDS", 1_024)?;
    let iterations = iterations("L2_PAIR_BENCH_ITERS")?;
    let (mut fixture, packets) = prefix_fixture(count)?;
    let source_bytes = fixture
        .frame_length
        .checked_add(16)
        .and_then(|l| l.checked_mul(count))
        .and_then(|l| l.checked_add(24))
        .ok_or("density capture length overflow")?;
    fixture.limits = Limits {
        frames: u64::try_from(count)?,
        bytes: source_bytes,
        units: count,
        range_observations: count,
        ..Limits::default()
    };
    for (divisor, group) in DENSITIES.into_iter().zip(&packets) {
        fixture.select_prefix(group)?;
        let expected = fixture.investigate()?;
        let hash = fixture.validate(&expected)?;
        let started = Instant::now();
        for _ in 0..iterations {
            black_box(black_box(&fixture).investigate()?);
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
