//! Full responses are recognized by their bytes, even when metadata is absent

use super::{TestResult, fs, http_exchange, pcap_from_frames, recover, stored_zip};

#[test]
fn binary_downloads_and_empty_archives() -> TestResult {
    let dir = tempfile::tempdir()?;
    let files = [
        stored_zip(&[("plain", b"one")])?,
        stored_zip(&[("alternate", b"two")])?,
        stored_zip(&[])?,
    ];
    let [plain, alt, empty] = &files;
    let pcap = super::capture(plain, false)?;
    let mut frames = Vec::new();
    for (port, mime, body) in [
        (45001, "application/octet-stream", plain.as_slice()),
        (45002, "application/x-zip-compressed", alt.as_slice()),
        (45003, "application/zip", empty.as_slice()),
        (45004, "text/plain", b"ordinary text".as_slice()),
        (45005, "application/octet-stream", pcap.as_slice()),
    ] {
        let request = b"GET /download HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        frames.extend(http_exchange(port, request, &response)?);
    }
    fs::write(dir.path().join("source.pcap"), pcap_from_frames(&frames)?)?;
    let result = recover(dir.path(), &[], 0)?;
    let report: serde_json::Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(
        report.pointer("/stages/http_body/negative"),
        Some(&serde_json::json!(1))
    );
    let download = format!("restored/{}.download", l2_workbench::sha256(&pcap));
    assert_eq!(fs::read(dir.path().join(download))?, pcap);
    for file in files {
        let hash = l2_workbench::sha256(&file);
        assert_eq!(
            fs::read(dir.path().join(format!("restored/{hash}.zip")))?,
            file
        );
    }
    recover(dir.path(), &["--verify"], 0)?;
    Ok(())
}
