//! Pin the synthetic challenge bytes before invoking any recovery operation
#[path = "captures/full.rs"]
mod full;
#[path = "captures/progress.rs"]
mod progress;

#[path = "captures/controls.rs"]
mod controls;
#[cfg(target_os = "linux")]
#[path = "captures/restart.rs"]
mod restart;

use super::{TestResult, artifact, digest, extract};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

struct Fixture {
    name: &'static str,
    capture: &'static str,
    http: &'static str,
    archive: &'static str,
    members: usize,
    expected_archives: u64,
}

const FIXTURES: [Fixture; 4] = [
    Fixture {
        name: "harbor",
        capture: "833bff56e293f3be484665b3e4053462469dc55943591370841527f789bbfc3f",
        http: "b4b3da501fdb1d7c7b3067f50dfd9bc3fa613e9ea101bc7649ba0526251ffd02",
        archive: "6c92e6c353a796c187dd6adde2a567c5a03e470ae2d114d4c1f14f6c947ce80f",
        members: 4,
        expected_archives: 1,
    },
    Fixture {
        name: "breakwater",
        capture: "0b4c636da7ec57d3c15169857ff6f6f9be8257256943c11a0b4cb2316676e354",
        http: "6ea5cc673a6f51ee9caba8c29182dbdab559cca46ae8c1a66a12a73f762fa858",
        archive: "816e3244e71db70cd55eea7902feefacdee90609ad817ad52a2623c0a32f37be",
        members: 3,
        expected_archives: 168,
    },
    Fixture {
        name: "undertow",
        capture: "3c4a82c1ac73fe4330d969b0d3be7b66982861e8ec9536149de1f49bfce9cae0",
        http: "b4c65f427eac0fc2d7519cac3523d635559891e8ac2fabb856cb4f0e892eab5a",
        archive: "5bb0fc1cdded847c75028e1d556ae01c8ca195242635fafd695dcb0362d569b5",
        members: 3,
        expected_archives: 216,
    },
    Fixture {
        name: "crosscurrent",
        capture: "fd03cc6f0e2b6a3ab774eb5e56d1fc5260d3d972820d65777a56c79102f6e89f",
        http: "012c0dfc21724813fe80a32683eb3dc9a03a485c501b2cfc881337adad95fe28",
        archive: "3440244dca67b4d57f5bd657d25271297744fe7207b86e1639e5e9383971b7d3",
        members: 3,
        expected_archives: 280,
    },
];

fn root() -> TestResult<PathBuf> {
    Ok(std::env::var_os("L2_CAPTURE_FIXTURES")
        .ok_or("set L2_CAPTURE_FIXTURES")?
        .into())
}

#[test]
#[ignore = "requires the synthetic capture regression directory"]
fn repeated_frames_keep_body_and_limitations() -> TestResult {
    for fixture in FIXTURES {
        let mut source = root()?.join("crosscurrent-recovery/framing");
        if fixture.name != "crosscurrent" {
            source.push(fixture.name);
        }
        for suffix in ["as-captured", "without-repeat"] {
            let capture = source.join(format!("{suffix}.pcap"));
            for profile in ["fast", "normal", "deep"] {
                check_repeated_body(&fixture, &capture, profile)?;
            }
        }
    }
    Ok(())
}

fn check_repeated_body(fixture: &Fixture, capture: &Path, profile: &str) -> TestResult {
    let temp = tempfile::tempdir()?;
    let dest = temp.path().join("result");
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .args([
            "extract",
            "--profile",
            profile,
            "--no-cache",
            "--memory-limit",
            "2GiB",
        ])
        .arg(capture)
        .arg("-o")
        .arg(&dest);
    let manifest = extract(command, capture, &dest)?;
    check_body(fixture, &dest, &manifest)
}

fn check_body(fixture: &Fixture, dest: &Path, manifest: &Value) -> TestResult {
    let item = manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or("artifacts")?
        .iter()
        .find(|a| a.get("sha256").and_then(Value::as_str) == Some(fixture.http))
        .ok_or("body digest missing")?;
    let bytes = fs::read(
        dest.join(
            item.get("file")
                .and_then(Value::as_str)
                .ok_or("artifact file")?,
        ),
    )?;
    assert_eq!(digest(&bytes), fixture.http);
    let proof = artifact(dest, manifest, &bytes)?;
    assert!(
        proof
            .get("provenance")
            .and_then(Value::as_array)
            .is_some_and(|rows| rows
                .iter()
                .any(|p| p.get("category").and_then(Value::as_str) == Some("native_http_body")))
    );
    if manifest.get("export_status").and_then(Value::as_str) == Some("partial") {
        assert!(fs::metadata(dest.join("limitations.txt"))?.len() > 0);
    }
    Ok(())
}

#[test]
#[ignore = "requires the synthetic capture regression directory"]
fn recover_from_original_captures() -> TestResult {
    for fixture in FIXTURES {
        let source = root()?.join(format!("{}.pcap", fixture.name));
        assert_eq!(digest(&fs::read(&source)?), fixture.capture);
        let temp = tempfile::tempdir()?;
        let dest = temp.path().join("package");
        let command = || {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_l2solver"));
            cmd.args(["workbench", "recover-collections"])
                .arg(&source)
                .arg("-o")
                .arg(&dest);
            cmd
        };
        let output = command().output()?;
        assert!(
            matches!(output.status.code(), Some(0 | 3)),
            "{} {output:?}",
            fixture.name
        );
        let report: Value = serde_json::from_slice(&output.stdout)?;
        let expected = dest.join(format!("{}.zip", fixture.archive));
        let bytes = fs::read(expected)?;
        assert_eq!(digest(&bytes), fixture.archive);
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes))?;
        assert_eq!(zip.len(), fixture.members);
        for i in 0..zip.len() {
            let mut member = Vec::new();
            std::io::Read::read_to_end(&mut zip.by_index(i)?, &mut member)?;
            assert_eq!(
                fs::read(dest.join(format!("{}.bin", digest(&member))))?,
                member
            );
        }
        assert_eq!(
            report.get("distinct_archives").and_then(Value::as_u64),
            Some(fixture.expected_archives),
            "{}",
            fixture.name
        );
        check_origins(&fixture, &dest)?;
        let verified = command().arg("--verify").output()?;
        assert_eq!(verified.status, output.status, "{verified:?}");
        let mut expected: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        expected
            .as_object_mut()
            .ok_or("report")?
            .insert("verified".into(), true.into());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&verified.stdout)?,
            expected
        );
    }
    Ok(())
}

fn check_origins(fixture: &Fixture, root: &std::path::Path) -> TestResult {
    use std::io::{BufRead, BufReader};
    let (name, commit, end, object, blocks) = match fixture.name {
        "undertow" => ("e8a86b93196591f99d", 1, 733_392, 1, 59),
        "crosscurrent" => ("555464ca02eb6a3522", 2, 1_359_632, 13, 65),
        _ => return Ok(()),
    };
    let mut matches = 0;
    for line in BufReader::new(fs::File::open(root.join("receipts.jsonl"))?).lines() {
        let line = line?;
        if !line.contains(fixture.archive) {
            continue;
        }
        let row: Value = serde_json::from_str(&line)?;
        if row.get("stage").and_then(Value::as_str) != Some("zip")
            || row.get("sha256").and_then(Value::as_str) != Some(fixture.archive)
        {
            continue;
        }
        matches += 1;
        assert_eq!(
            row.pointer("/source/name").and_then(Value::as_str),
            Some(name)
        );
        for (key, value) in [("object_id", object), ("commit", commit), ("wal_end", end)] {
            assert_eq!(
                row.pointer(&format!("/source/object/{key}"))
                    .and_then(Value::as_u64),
                Some(value)
            );
        }
        assert_eq!(
            row.pointer("/source/object/blocks")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(blocks)
        );
    }
    assert_eq!(matches, 1);
    Ok(())
}

// Select original classic PCAP records, including their timestamps and any
// repeat observations. Each caller pins the complete selected byte stream
fn selected_records(
    capture: &str,
    last_packet: u32,
    include: impl Fn(u32, &[u8]) -> bool,
) -> TestResult<Vec<u8>> {
    use std::io::{BufReader, Read};

    let mut input = BufReader::new(fs::File::open(root()?.join(capture))?);
    let mut selected = vec![0; 24];
    input.read_exact(&mut selected)?;
    let mut packet = vec![0; 65_535];
    for number in 1..=last_packet {
        let mut header = [0; 16];
        input.read_exact(&mut header)?;
        let length = u32::from_le_bytes(header[8..12].try_into()?);
        let data = packet
            .get_mut(..usize::try_from(length)?)
            .ok_or("bad pcap length")?;
        input.read_exact(data)?;
        if include(number, data) {
            selected.extend_from_slice(&header);
            selected.extend_from_slice(data);
        }
    }
    Ok(selected)
}

fn fast_512_mib(source: &Path, dest: &Path, jobs: &str) -> TestResult<Value> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .args([
            "extract",
            "--profile",
            "fast",
            "--no-cache",
            "--memory-limit",
            "512MiB",
            "--jobs",
            jobs,
        ])
        .arg(source)
        .arg("-o")
        .arg(dest);
    let status = progress::run(&mut command)?;
    super::check_extraction(source, dest, status)
}

#[test]
#[ignore = "requires the synthetic capture regression directory"]
fn adjacent_dense_flows_preserve_evidence_at_512_mib() -> TestResult {
    // Flows 949 through 952 have five interleaved packets for other flows
    let selected = selected_records("undertow.pcap", 25_193, |number, _| {
        number >= 24_980 && !matches!(number, 25_019 | 25_056 | 25_057 | 25_129 | 25_177)
    })?;
    assert_eq!(
        digest(&selected),
        "69965f098993faf37a10f3935d6996d35d6b126de1d0f42ada1a578aa542276a"
    );
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("adjacent.pcap");
    fs::write(&source, selected)?;
    let mut baseline = None;
    for jobs in ["1", "4"] {
        let dest = temp.path().join(jobs);
        let manifest = fast_512_mib(&source, &dest, jobs)?;
        super::assert_manifest_u64s(
            &manifest,
            &[
                (
                    "/discovery_coverage/recovery/omitted_record_input_frames",
                    0,
                ),
                (
                    "/discovery_coverage/recovery/record_applications/selected_inputs",
                    177_796,
                ),
            ],
        )?;
        let evidence = digest(&super::decode_evidence_sidecar(&dest)?.2);
        let findings = (
            manifest.get("artifacts").ok_or("artifacts")?.clone(),
            evidence,
        );
        if let Some(expected) = &baseline {
            assert!(expected == &findings, "worker count changed the evidence");
        } else {
            baseline = Some(findings);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires the synthetic capture regression directory"]
fn harbor_final_cohort_retains_all_bodies_at_512_mib() -> TestResult {
    // The last IP pair in Harbor contains 40 TCP flows and 21 repeated
    // payloads. Restrict selection to its Ethernet/IPv4 address pair
    let selected = selected_records("harbor.pcap", 47_979, |_, frame| {
        frame.get(23) == Some(&6)
            && matches!(
                frame.get(26..34),
                Some([10, 44, 2, 12, 10, 44, 2, 35] | [10, 44, 2, 35, 10, 44, 2, 12])
            )
    })?;
    assert_eq!(
        digest(&selected),
        "0424e0985f75d3a720bbf2ba4c3e3ab691a590456f3640dc857261da5ee235c7"
    );
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("harbor-cohort.pcap");
    fs::write(&source, selected)?;
    let manifest = fast_512_mib(&source, &temp.path().join("result"), "4")?;
    super::assert_manifest_u64s(
        &manifest,
        &[
            ("/full_source_coverage/source/packet_records", 1_850),
            ("/full_source_coverage/analysis/complete_flows", 40),
            ("/full_source_coverage/cohort_analysis/complete_groups", 1),
            ("/full_source_coverage/cohort_analysis/reanalyzed_flows", 40),
            (
                "/full_source_coverage/cohort_analysis/retained_records",
                1_850,
            ),
            ("/full_source_coverage/cohort_analysis/omitted_records", 0),
            ("/evidence/coverage/retained_cases", 41),
            (
                "/discovery_coverage/recovery/omitted_record_input_frames",
                0,
            ),
        ],
    )?;
    // Independent TCP sequence ordering and HTTP Content-Length checks gave
    // 38 distinct bodies. Pin the sorted lowercase SHA-256 strings together
    check_artifacts(
        &manifest,
        38,
        "591e98dc04c849348e674ba5318edf5311f1c67f5db5d286774f7d78c3264a3c",
    )
}

#[test]
#[ignore = "requires the synthetic capture regression directory"]
fn harbor_dense_cohorts_drain_frame_and_record_queues() -> TestResult {
    // Keep the TCP directions together. Their competing frame proposals
    // previously exceeded the active graph before the first index page ran
    for (peers, last, packets, flows, count, capture_hash, body_hash) in [
        (
            [10, 27],
            53_415,
            189,
            5,
            5,
            "8b880f556f902452b06109d964d83113bdbfddbea9877a40d11f5b1176d6f1f5",
            "74bcaaa65780967ed11bfbf4c170f8e89d4db348d06aacd99388f2dbf60b4b5f",
        ),
        (
            [10, 28],
            53_590,
            265,
            8,
            8,
            "4851ed4edd6faa51a8158e843bb0b603bf1d2d11c8d751d3371fc07736527bc3",
            "44edf9a4c2a1447d401514315d20a634e8407dda52b93853a6203d49b737c81d",
        ),
        (
            [10, 32],
            51_830,
            124,
            4,
            4,
            "114e5385bf64c9e3040f5597187fc6723ab9d933652646e1533d8f570379c756",
            "7248c02c21a1613aa172298faf3ad70d7a1a8a669a5fa66f9f2b4fc867bd0d46",
        ),
        (
            [5, 28],
            33_216,
            5_482,
            130,
            124,
            "9b007db68ba72bdd9893099a9181e6e3c4711c3c7ca32cce8bf341bbf2a55fa7",
            "24d67f9f1f0e5e260856849b9ba015d3f4f409323871cf772e8e0b4ca40a774c",
        ),
    ] {
        let selected = selected_records("harbor.pcap", last, |_, frame| {
            frame.get(23) == Some(&6)
                && matches!(frame.get(26..34), Some([10,44,2,a,10,44,2,b])
                    if [*a, *b] == peers || [*b, *a] == peers)
        })?;
        assert_eq!(digest(&selected), capture_hash);
        let manifest = extract_dense(&selected)?;
        super::assert_manifest_u64s(
            &manifest,
            &[
                ("/full_source_coverage/source/packet_records", packets),
                ("/full_source_coverage/analysis/complete_flows", flows),
                (
                    "/full_source_coverage/cohort_analysis/reanalyzed_flows",
                    flows,
                ),
                ("/evidence/coverage/retained_cases", flows + 1),
                (
                    "/discovery_coverage/recovery/omitted_record_input_frames",
                    0,
                ),
            ],
        )?;
        check_artifacts(&manifest, count, body_hash)?;
    }
    Ok(())
}

fn extract_dense(selected: &[u8]) -> TestResult<Value> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("harbor-dense.pcap");
    fs::write(&source, selected)?;
    let dest = temp.path().join("result");
    fast_file(&source, &dest)
}

#[test]
#[ignore = "requires the synthetic capture regression directory"]
fn crosscurrent_decoded_tar_retains_every_member_offset_and_digest() -> TestResult {
    check_transfer(
        53_003,
        8_286,
        304,
        "cd2c36723a923c5efd42c1e1955b5cfd897ce0b97bb3250b853072a6892cfaa6",
        &TarAnswer {
            blob: "sha256:b6bf821539074b98005675545304774a951a45107ab1d8db055e6488f1df07d6",
            length: 440_320,
            files: 51,
            table: "42ba863c9e4fe0871a501d7ed4777028e372fb8342ca5cb7ce39ddb1dc05cbe9",
        },
    )?;
    // The longest archive has 100 possible fixed strides up to 4096 bytes
    check_transfer(
        53_012,
        84_275,
        473,
        "d2e60bb736107e1b1ea126b5893514a73ec0f2710ada1d7536961f566e533216",
        &TarAnswer {
            blob: "sha256:d909957c8e88d26b628a44a17ca28b405581c4263246b03d220a37a4c35805d3",
            length: 645_120,
            files: 73,
            table: "cbae993fceca06886816a3c99fddc1a63ac3d6b4b0810bb610c33a61169d92b3",
        },
    )
}

struct TarAnswer {
    blob: &'static str,
    length: usize,
    files: usize,
    table: &'static str,
}

fn check_transfer(port: u16, last: u32, count: u64, hash: &str, answer: &TarAnswer) -> TestResult {
    // Pin the entire subset, including retransmissions and handshake packets
    let port = port.to_be_bytes();
    let bytes = selected_records("crosscurrent.pcap", last, |_, frame| {
        frame.get(23) == Some(&6)
            && (frame.get(34..36) == Some(&port) || frame.get(36..38) == Some(&port))
    })?;
    assert_eq!(digest(&bytes), hash);
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("ftp-data.pcap");
    let dest = dir.path().join("result");
    fs::write(&source, bytes)?;
    let manifest = fast_file(&source, &dest)?;
    super::assert_manifest_u64s(
        &manifest,
        &[
            ("/full_source_coverage/source/packet_records", count),
            ("/evidence/coverage/retained_cases", 1),
            (
                "/discovery_coverage/recovery/omitted_record_input_frames",
                0,
            ),
        ],
    )?;

    check_tar_members(&dest, answer)
}

fn check_tar_members(dest: &Path, answer: &TarAnswer) -> TestResult {
    use l2_workbench::evidence::{
        PUBLISHED_EVIDENCE_ENCODING_VERSION, PublishedEvent, PublishedEvidenceLimits,
        visit_published_evidence,
    };
    let input = fs::File::open(dest.join("evidence.jsonl.gz"))?;
    let reader = std::io::BufReader::new(flate2::read::MultiGzDecoder::new(input));
    let mut decoded = None;
    let mut receipt = None;
    let mut members = Vec::new();
    visit_published_evidence(
        PUBLISHED_EVIDENCE_ENCODING_VERSION,
        reader,
        PublishedEvidenceLimits::new(u64::MAX, 32 << 20),
        |event| {
            if let PublishedEvent::Node(node, len) = event {
                if node.kind == "decoding_output" && node.blob.as_deref() == Some(answer.blob) {
                    assert_eq!(len, Some(answer.length));
                    decoded = Some(node.id);
                }
                if node.kind == "tar_framing_receipt" && node.blob.as_deref() == Some(answer.blob) {
                    assert!(decoded.is_some());
                    assert_eq!(
                        node.details.get("input_node").and_then(Value::as_u64),
                        decoded
                    );
                    assert_eq!(
                        node.details.get("regular_files"),
                        Some(&serde_json::json!(answer.files))
                    );
                    receipt = Some(node.id);
                }
                if node.kind == "tar_member" {
                    assert!(receipt.is_some());
                    assert_eq!(
                        node.details.get("receipt_node").and_then(Value::as_u64),
                        receipt
                    );
                    let offset = node
                        .details
                        .get("data_offset")
                        .and_then(Value::as_u64)
                        .ok_or_else(|| std::io::Error::other("missing member offset"))?;
                    let hash = node
                        .blob
                        .as_deref()
                        .and_then(|id| id.strip_prefix("sha256:"))
                        .ok_or_else(|| std::io::Error::other("missing member hash"))?;
                    let length =
                        len.ok_or_else(|| std::io::Error::other("missing member length"))?;
                    members.push(format!("{offset}:{length}:{hash}"));
                }
            }
            Ok(())
        },
    )?;
    // Python gzip and tarfile independently read the original TCP payload
    assert_eq!(members.len(), answer.files);
    assert_eq!(digest(members.concat().as_bytes()), answer.table);
    Ok(())
}

fn fast_file(source: &Path, dest: &Path) -> TestResult<Value> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_l2solver"));
    command
        .args([
            "extract",
            "--no-cache",
            "--profile",
            "fast",
            "--jobs",
            "4",
            "--memory-limit",
            "512MiB",
            "--execution-memory-limit",
            "2GiB",
        ])
        .arg(source)
        .arg("-o")
        .arg(dest);
    let status = progress::run(&mut command)?;
    super::check_extraction(source, dest, status)
}

fn check_artifacts(manifest: &Value, count: usize, expected: &str) -> TestResult {
    let mut hashes = manifest
        .get("artifacts")
        .and_then(Value::as_array)
        .ok_or("artifacts")?
        .iter()
        .map(|item| {
            item.get("sha256")
                .and_then(Value::as_str)
                .ok_or("missing artifact hash")
        })
        .collect::<Result<Vec<_>, _>>()?;
    hashes.sort_unstable();
    assert_eq!(hashes.len(), count);
    assert_eq!(digest(hashes.concat().as_bytes()), expected);
    Ok(())
}
