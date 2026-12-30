//! Whole-capture general extraction exercises scheduling beyond the isolated controls

use super::{FIXTURES, Fixture, TestResult, check_body, digest, fast_file, root};
use std::{fs, time::Instant};

#[test]
#[ignore = "full general extraction via scripts/test-extraction.sh --full-captures"]
fn harbor() -> TestResult {
    replay(&FIXTURES[0], 54_071, 2_448, 148)
}

#[test]
#[ignore = "full general extraction via scripts/test-extraction.sh --full-captures"]
fn breakwater() -> TestResult {
    replay(&FIXTURES[1], 121_785, 4_004, 225)
}

#[test]
#[ignore = "full general extraction via scripts/test-extraction.sh --full-captures"]
fn undertow() -> TestResult {
    replay(&FIXTURES[2], 142_932, 4_045, 252)
}

#[test]
#[ignore = "full general extraction via scripts/test-extraction.sh --full-captures"]
fn crosscurrent() -> TestResult {
    replay(&FIXTURES[3], 162_447, 4_007, 263)
}

fn replay(fixture: &Fixture, packets: u64, flows: u64, cohorts: u64) -> TestResult {
    let source = root()?.join(format!("{}.pcap", fixture.name));
    assert_eq!(digest(&fs::read(&source)?), fixture.capture);
    let mut directory = tempfile::Builder::new();
    directory.prefix(fixture.name);
    let temp = if let Some(parent) = std::env::var_os("L2_CAPTURE_OUTPUT") {
        // A fresh private directory prevents a previous run from answering this one
        directory.disable_cleanup(true).tempdir_in(parent)?
    } else {
        directory.tempdir()?
    };
    let dest = temp.path().join("result");
    eprintln!("{} output={}", fixture.name, dest.display());
    let start = Instant::now();
    let manifest = fast_file(&source, &dest)?;
    check_body(fixture, &dest, &manifest)?;
    super::super::assert_manifest_u64s(
        &manifest,
        &[
            ("/full_source_coverage/source/packet_records", packets),
            ("/full_source_coverage/analysis/flows", flows),
            (
                "/full_source_coverage/cohort_analysis/multi_flow_groups",
                cohorts,
            ),
            ("/discovery_coverage/recovery/flow_cases", flows),
            ("/discovery_coverage/recovery/cohort_cases", cohorts),
            ("/evidence/coverage/retained_cases", flows + cohorts),
            (
                "/discovery_coverage/recovery/omitted_record_input_frames",
                0,
            ),
        ],
    )?;
    eprintln!(
        "{} elapsed_s={} artifacts={} evidence_bytes={}",
        fixture.name,
        start.elapsed().as_secs(),
        manifest
            .get("artifacts")
            .and_then(serde_json::Value::as_array)
            .ok_or("artifacts")?
            .len(),
        manifest
            .pointer("/evidence/coverage/retained_bytes")
            .ok_or("evidence bytes")?
    );
    Ok(())
}
