//! Known bytes cross flow boundaries without consulting a saved case

mod extension;
mod http;
mod recursive;

use crate::{
    archive_support::stored_zip,
    packet_support::{pcap_from_frames, tcp_frame_on_connection},
};
use std::{
    error::Error,
    fs,
    path::Path,
    process::{Command, Output},
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn invoke(dir: &Path, args: &[&str], expected: i32) -> TestResult<Output> {
    let result = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .current_dir(dir)
        .args(args)
        .output()?;
    assert_eq!(result.status.code(), Some(expected), "{args:?} {result:?}");
    Ok(result)
}

fn recover(dir: &Path, options: &[&str], expected: i32) -> TestResult<Output> {
    let mut args = vec![
        "workbench",
        "recover-collections",
        "source.pcap",
        "--directory",
        "restored",
    ];
    args.extend_from_slice(options);
    invoke(dir, &args, expected)
}

fn http_exchange(port: u16, request: &[u8], reply: &[u8]) -> TestResult<[Vec<u8>; 4]> {
    Ok([
        tcp_frame_on_connection(port, 80, false, 1, 0, 2, b"")?,
        tcp_frame_on_connection(port, 80, true, 4, 2, 0x12, b"")?,
        tcp_frame_on_connection(port, 80, false, 2, 5, 0x18, request)?,
        tcp_frame_on_connection(port, 80, true, 5, 2, 0x18, reply)?,
    ])
}

fn capture(zip: &[u8], conflict: bool) -> TestResult<Vec<u8>> {
    range_capture(zip, conflict, None)
}

fn range_capture(zip: &[u8], conflict: bool, tag: Option<&str>) -> TestResult<Vec<u8>> {
    let mut frames = Vec::new();
    let split = zip.len() / 2;
    for (port, start, end) in [
        (44001, split, zip.len()),
        (44002, 0, split + 2),
        (44003, 0, split + 2),
    ] {
        let host = if tag.is_some() && port == 44001 {
            "mirror"
        } else {
            "example"
        };
        let request = format!("GET /test HTTP/1.1\r\nHost: {host}.test\r\n\r\n");
        let tag = tag.unwrap_or("partset");
        let mut response = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\n\
             ETag: \"{tag}\"\r\nContent-Range: bytes {start}-{}/{}\r\n\r\n",
            end - start,
            end - 1,
            zip.len()
        )
        .into_bytes();
        response.extend_from_slice(zip.get(start..end).ok_or("range")?);
        if conflict && port == 44003 {
            *response.last_mut().ok_or("body")? ^= 1;
        }
        frames.extend(http_exchange(port, request.as_bytes(), &response)?);
    }
    pcap_from_frames(&frames)
}

#[test]
fn missing_input_names_capture_in_both_investigation_modes() -> TestResult {
    let root = tempfile::tempdir()?;
    for (input, extra) in [
        ("missing input.pcap", None),
        ("missing/input.pcap", None),
        ("missing input.pcap", Some("--disposable")),
    ] {
        let mut args = vec!["investigate", input, "-o", "result"];
        args.extend(extra);
        let output = invoke(root.path(), &args, 1)?;
        let error = std::str::from_utf8(&output.stderr)?;
        assert!(error.contains("read input capture"), "{error}");
        assert_eq!(error.matches(input).count(), 1, "{error}");
        assert!(error.contains("os error 2"), "{error}");
        assert!(!error.contains("cache filesystem"), "{error}");
        assert_eq!(fs::read_dir(root.path())?.count(), 0);
    }
    Ok(())
}

#[test]
fn occupied_output_is_reported_before_staging() -> TestResult {
    let root = tempfile::tempdir()?;
    let output = root.path().join("prior case");
    fs::create_dir(&output)?;
    let marker = output.join("keep");
    fs::write(&marker, b"original")?;
    let result = invoke(
        root.path(),
        &["investigate", "in.pcap", "-o", "prior case"],
        1,
    )?;
    let error = std::str::from_utf8(&result.stderr)?;
    assert!(
        error.contains("prior case") && error.contains("already exists"),
        "{error}"
    );
    assert!(!error.contains("appeared"), "{error}");
    assert_eq!(fs::read(marker)?, b"original");
    assert_eq!(fs::read_dir(root.path())?.count(), 1);
    Ok(())
}

#[test]
fn overlap_and_source_replay() -> TestResult {
    let root = tempfile::tempdir()?;
    let zip = stored_zip(&[("sample", b"ordered result")])?;
    fs::write(root.path().join("source.pcap"), capture(&zip, false)?)?;
    recover(root.path(), &[], 0)?;
    let path = root
        .path()
        .join("restored")
        .join(format!("{}.zip", l2_workbench::sha256(&zip)));
    assert_eq!(fs::read(&path)?, zip);
    recover(root.path(), &["--verify"], 0)?;
    fs::write(&path, b"changed")?;
    recover(root.path(), &["--verify"], 1)?;
    Ok(())
}

#[test]
fn conflicting_repeat_is_not_a_completed_collection() -> TestResult {
    let root = tempfile::tempdir()?;
    let zip = stored_zip(&[("sample", b"ordered result")])?;
    fs::write(root.path().join("source.pcap"), capture(&zip, true)?)?;
    recover(root.path(), &[], 3)?;
    let verified = recover(root.path(), &["--verify"], 3)?;
    let verdict: serde_json::Value = serde_json::from_slice(&verified.stdout)?;
    assert_eq!(verdict.get("verified"), Some(&true.into()));
    assert_eq!(verdict.get("complete"), Some(&false.into()));
    assert!(
        !root
            .path()
            .join("restored")
            .join(format!("{}.zip", l2_workbench::sha256(&zip)))
            .exists()
    );
    Ok(())
}

#[test]
fn chunked_archive_keeps_original_packet_offsets() -> TestResult {
    let root = tempfile::tempdir()?;
    let body = stored_zip(&[("mixed", &[b'X'; 5000])])?;
    let request = b"GET /bundle HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let mut reply =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_vec();
    for chunk in body.chunks(1) {
        reply.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        reply.extend_from_slice(chunk);
        reply.extend_from_slice(b"\r\n");
    }
    reply.extend_from_slice(b"0\r\n\r\n");
    let frames = http_exchange(44200, request, &reply)?;
    fs::write(root.path().join("source.pcap"), pcap_from_frames(&frames)?)?;
    recover(root.path(), &[], 0)?;
    let receipts = fs::read_to_string(root.path().join("restored/receipts.jsonl"))?;
    let records: Vec<serde_json::Value> = receipts
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let flow = records
        .iter()
        .find(|r| r.get("stage") == Some(&serde_json::json!("flow")))
        .ok_or("missing flow counter")?;
    assert_eq!(flow.get("status"), Some(&serde_json::json!("completed")));
    assert_eq!(flow.get("packets"), Some(&serde_json::json!(4)));
    let progress = records
        .iter()
        .find(|r| r.get("stage").and_then(serde_json::Value::as_str) == Some("http_chunks"))
        .ok_or("no chunk diagnostics")?;
    assert_eq!(progress.get("used"), Some(&serde_json::json!(body.len())));
    assert_eq!(
        progress.pointer("/messages/0/terminator_examined"),
        Some(&serde_json::json!(true))
    );
    let mut rebuilt = Vec::new();
    let mut pages = 0;
    for record in records
        .iter()
        .filter(|r| r.get("stage").and_then(serde_json::Value::as_str) == Some("http"))
    {
        pages += 1;
        let packets: Vec<[usize; 4]> = serde_json::from_value(
            record
                .pointer("/source/packets")
                .ok_or("missing packet mapping")?
                .clone(),
        )?;
        assert_eq!(record.get("start"), Some(&serde_json::json!(rebuilt.len())));
        for [packet, offset, _, length] in packets {
            assert_eq!(packet, 4);
            rebuilt.extend_from_slice(
                frames
                    .get(packet - 1)
                    .and_then(|f| f.get(offset..offset + length))
                    .ok_or("packet mapping")?,
            );
        }
    }
    assert!(pages > 1);
    assert_eq!(rebuilt, body);
    recover(root.path(), &["--verify"], 0)?;
    Ok(())
}

#[test]
fn mirror_join_requires_verified_whole_body_digest() -> TestResult {
    let zip = stored_zip(&[("sample", b"cross-host content")])?;
    let digest = l2_workbench::sha256(&zip);
    for (tag, valid) in [
        (&digest[..], true),
        ("opaque", false),
        (&"0".repeat(64), false),
    ] {
        let root = tempfile::tempdir()?;
        fs::write(
            root.path().join("source.pcap"),
            range_capture(&zip, false, Some(tag))?,
        )?;
        recover(root.path(), &[], if valid { 0 } else { 3 })?;
        assert_eq!(
            root.path()
                .join("restored")
                .join(format!("{digest}.zip"))
                .exists(),
            valid
        );
    }
    Ok(())
}

#[test]
fn collection_workspace_reuses_commits_and_rejects_changes() -> TestResult {
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let zip = stored_zip(&[("data", b"committed")])?;
    let source = root.join("source.pcap");
    let capture_bytes = capture(&zip, false)?;
    fs::write(&source, &capture_bytes)?;
    let resume = |code| recover(root, &["--resume", "job"], code);
    let initial = recover(root, &["--workspace", "job"], 0)?;
    let receipt = fs::read(root.join("restored/receipts.jsonl"))?;
    let db = rusqlite::Connection::open(root.join("job/collections.sqlite"))?;
    let pages = || db.query_row("SELECT COUNT(*) FROM commits", [], |r| r.get::<_, u64>(0));
    let count = pages()?;
    assert!(count >= 3);
    fs::rename(root.join("restored"), root.join("reference"))?;
    let resumed = resume(0)?;
    assert_eq!(resumed.stdout, initial.stdout);
    assert_eq!(fs::read(root.join("restored/receipts.jsonl"))?, receipt);
    assert_eq!(pages()?, count);
    resume(0)?;
    fs::write(root.join("restored/report.json"), b"damaged")?;
    resume(1)?;
    fs::rename(root.join("restored"), root.join("tampered"))?;
    fs::write(&source, capture(&zip, true)?)?;
    resume(1)?;
    fs::write(&source, capture_bytes)?;
    db.execute("UPDATE parts SET receipt='{}' WHERE rowid=1", [])?;
    resume(1)?;
    assert!(!root.join("restored").exists());
    Ok(())
}

#[test]
fn out_of_scope_stream_has_negative_receipt() -> TestResult {
    let dir = tempfile::tempdir()?;
    let frames = [
        tcp_frame_on_connection(45200, 80, false, 1, 0, 2, b"")?,
        tcp_frame_on_connection(45200, 80, true, 4, 2, 0x12, b"")?,
        tcp_frame_on_connection(45200, 80, false, 2, 5, 0x18, b"nothing here")?,
    ];
    fs::write(dir.path().join("source.pcap"), pcap_from_frames(&frames)?)?;
    recover(dir.path(), &[], 0)?;
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join("restored/receipts.jsonl"))?)?;
    assert_eq!(receipt.get("status"), Some(&serde_json::json!("negative")));
    assert_eq!(receipt.get("flow"), Some(&serde_json::json!(1)));
    assert_eq!(receipt.get("packets"), Some(&serde_json::json!(3)));
    Ok(())
}
