#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;
#[path = "../../../tests/fixtures/lldp_limit.rs"]
mod lldp_limit;
#[path = "../src/report.rs"]
mod report;

use std::{error::Error, path::Path, process::Command};

#[test]
fn assessment_boundary() -> Result<(), Box<dyn Error>> {
    let exact = lldp_limit::frame(125, &[0, 0]);
    let parsed = report::assess_with_link_type(l2_capture::LinkType::Ethernet, &exact);
    assert_eq!(parsed.status, report::Status::Parsed);
    assert_eq!(parsed.lldp.ok_or("missing LLDP frame")?.tlvs.len(), 128);

    for tail in [&[0x54, 0, 0, 0][..], &[0x54, 1][..]] {
        let bytes = lldp_limit::frame(125, tail);
        let limited = report::assess(&bytes);
        assert_eq!(limited.status, report::Status::Unsupported);
        assert!(limited.network.is_some());
        assert!(limited.lldp.is_none());
        assert_eq!(
            limited.diagnostic.as_deref(),
            Some("LLDP assessment limit reached after 128 TLVs")
        );
    }

    let malformed = lldp_limit::frame(124, &[0x54, 1]);
    let assessment = report::assess(&malformed);
    assert_eq!(assessment.status, report::Status::Malformed);
    assert!(
        assessment
            .diagnostic
            .is_some_and(|text| text.contains("malformed LLDP"))
    );
    Ok(())
}

#[test]
fn cli_outputs() -> Result<(), Box<dyn Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("limit.pcap");
    for (count, tail, expected_status, exit) in [
        (125, &[0, 0][..], "parsed", 0),
        (125, &[0x54, 0, 0, 0][..], "unsupported", 3),
        (125, &[0x54, 1][..], "unsupported", 3),
        (124, &[0x54, 1][..], "malformed", 3),
    ] {
        let frame = lldp_limit::frame(count, tail);
        write_capture(&path, &frame)?;
        check_json(&path, &frame, expected_status, exit)?;
        check_text(&path, expected_status, exit)?;
        check_survey(&path, expected_status, exit)?;
    }
    Ok(())
}

fn write_capture(path: &Path, frame: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut capture = captures::LLDP.get(..24).ok_or("capture header")?.to_vec();
    let length = u32::try_from(frame.len())?;
    for field in [1_u32, 0, length, length] {
        capture.extend_from_slice(&field.to_le_bytes());
    }
    capture.extend_from_slice(frame);
    std::fs::write(path, capture)?;
    Ok(())
}

fn check_json(path: &Path, frame: &[u8], status: &str, exit: i32) -> Result<(), Box<dyn Error>> {
    let json = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("json")
        .arg(path)
        .output()?;
    assert_eq!(json.status.code(), Some(exit));
    let first = json
        .stdout
        .split(|byte| *byte == b'\n')
        .next()
        .ok_or("frame")?;
    let record: serde_json::Value = serde_json::from_slice(first)?;
    assert_eq!(record.get("status"), Some(&serde_json::json!(status)));
    assert_eq!(record.get("raw_bytes"), Some(&serde_json::json!(frame)));
    if status == "unsupported" {
        assert_eq!(
            record.get("diagnostic"),
            Some(&serde_json::json!(
                "LLDP assessment limit reached after 128 TLVs"
            ))
        );
    }
    Ok(())
}

fn check_text(path: &Path, status: &str, exit: i32) -> Result<(), Box<dyn Error>> {
    for mode in ["inspect", "observe"] {
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg(mode)
            .arg(path)
            .output()?;
        assert_eq!(output.status.code(), Some(exit), "{mode}");
        let text = String::from_utf8(output.stdout)?;
        assert!(
            text.contains(&format!("malformed={}", u8::from(status == "malformed"))),
            "{mode}: {text}"
        );
        if status == "unsupported" {
            assert!(text.contains("LLDP assessment limit reached after 128 TLVs"));
            assert!(text.contains("incomplete"));
        }
    }
    Ok(())
}

fn check_survey(path: &Path, status: &str, exit: i32) -> Result<(), Box<dyn Error>> {
    let limited = status == "unsupported";
    let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .arg("survey")
        .arg(path)
        .args(["--format", "json"])
        .output()?;
    assert_eq!(output.status.code(), Some(exit));
    let survey: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(
        survey.pointer("/quality/incomplete"),
        Some(&serde_json::json!(limited))
    );
    assert_eq!(
        survey.pointer("/quality/malformed"),
        Some(&serde_json::json!(u8::from(status == "malformed")))
    );
    assert_eq!(
        survey.get("analysis_complete"),
        Some(&serde_json::json!(exit == 0))
    );
    assert_eq!(
        survey
            .pointer("/interfaces/0/neighbors")
            .and_then(serde_json::Value::as_array)
            .ok_or("neighbors")?
            .len(),
        usize::from(exit == 0)
    );
    if limited {
        let output = Command::new(env!("CARGO_BIN_EXE_l2solver"))
            .arg("survey")
            .arg(path)
            .arg("-vv")
            .output()?;
        assert_eq!(output.status.code(), Some(3));
        let text = String::from_utf8(output.stdout)?;
        assert!(text.contains("Analysis     INCOMPLETE"));
        assert!(text.contains("malformed=0 invalid=0 truncated=0 dropped=0 incomplete=true"));
    }
    Ok(())
}
