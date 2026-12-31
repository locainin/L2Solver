mod replay;

use super::{case_support::located_records, support::tcp};
use l2_workbench::{
    investigation::{BuildInput, BuildResult, build},
    sha256,
};
use serde_json::{Value, json};
use std::error::Error;

const ENVELOPE: &[u8] =
    b"EHLO relay.example\r\nMAIL FROM:<a@example>\r\nRCPT TO:<b@example>\r\nDATA\r\n";
const END: &[u8] = b".\r\nQUIT\r\n";

fn session(payload: &[u8], fin: bool) -> Result<BuildResult, Box<dyn Error>> {
    // Use an unrelated port and split the greeting between packet boundaries
    let (first, rest) = payload.split_at_checked(3).ok_or("short test payload")?;
    let (records, length) = located_records(vec![
        tcp(false, 100, 2, b"")?,
        tcp(false, 101, 0x18, first)?,
        tcp(false, 104, if fin { 0x19 } else { 0x18 }, rest)?,
    ])?;
    build(BuildInput {
        label: "candidate.pcap",
        length,
        sha256_hex: &sha256(payload),
        records: &records,
        frames_seen: u64::try_from(records.len())?,
    })
}

fn checks(result: &BuildResult) -> Result<&Value, Box<dyn Error>> {
    Ok(&result
        .case
        .nodes()
        .iter()
        .find(|node| node.kind == "application_checks")
        .ok_or("missing parser checks")?
        .details)
}

#[test]
fn http_body_preserves_the_alternate_ftp_limit() -> Result<(), Box<dyn Error>> {
    let data = b"1,2\r\n".repeat(256);
    let head = format!(
        "POST /data HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        data.len()
    );
    let payload = [head.as_bytes(), &data].concat();
    let result = session(&payload, true)?;
    let report = checks(&result)?;
    assert_eq!(report.pointer("/http/status"), Some(&json!("complete")));
    assert_eq!(
        report.pointer("/ftp/budget_impact"),
        Some(&json!("alternative_candidate"))
    );
    assert_eq!(
        report.pointer("/ftp/budget_omissions"),
        Some(&json!([{"budget":"entries", "range":{"offset":payload.len()-15,"length":15}}]))
    );
    assert_eq!(
        report.get("http_body_candidate"),
        Some(&json!({"offset":head.len(),"length":data.len()}))
    );
    assert!(result.complete && result.case.collection_complete());

    // Missing data, a missing FIN and bytes beyond the declared body keep the omission blocking
    let mut short = payload.clone();
    short.pop();
    let extra = [payload.as_slice(), b"NOOP\r\n"].concat();
    for (bytes, fin) in [(&short, true), (&payload, false), (&extra, true)] {
        let result = session(bytes, fin)?;
        assert!(!result.complete);
        assert_eq!(
            checks(&result)?.pointer("/ftp/budget_impact"),
            Some(&json!("incomplete"))
        );
    }
    Ok(())
}

#[test]
fn smtp_retains_ftp_coverage_across_entry_limit() -> Result<(), Box<dyn Error>> {
    // Identical byte counts isolate the extra CRLF at the parser boundary
    let data = b"reading 1234\r\n".repeat(249);
    for (line, limited) in [(b"abcde\r\n".as_slice(), false), (b"a\r\nbc\r\n", true)] {
        let payload = [ENVELOPE, &data, line, END].concat();
        let result = session(&payload, true)?;
        assert!(result.complete, "{:?}", result.case.limitations());
        assert!(result.case.collection_complete());
        let run = result
            .case
            .nodes()
            .iter()
            .find(|node| node.kind == "tcp_byte_run")
            .ok_or("missing TCP run")?;
        let retained = run
            .blob
            .as_deref()
            .and_then(|id| result.case.blob(id))
            .ok_or("missing TCP bytes")?;
        assert_eq!(retained.bytes, payload);
        let report = checks(&result)?;
        let ftp = report.get("ftp").ok_or("missing FTP candidate")?;
        assert_eq!(ftp.get("items"), Some(&json!(256)));
        if limited {
            assert_eq!(
                ftp.get("budget_impact"),
                Some(&json!("alternative_candidate"))
            );
            assert_eq!(
                ftp.get("budget_omissions"),
                Some(&json!([{
                    "budget":"entries", "range":{"offset":payload.len()-6, "length":6}
                }]))
            );
            assert_eq!(
                report.get("smtp_data_candidate"),
                Some(&json!({
                    "offset":ENVELOPE.len(), "length":data.len()+line.len()
                }))
            );
        } else {
            assert_eq!(ftp.get("budget_omissions"), Some(&json!([])));
        }
    }
    Ok(())
}

#[test]
fn smtp_dot_stuffing_keeps_the_wire_range() -> Result<(), Box<dyn Error>> {
    let prefix = b"helo relay.example\r\nmail from:<>\r\nrcpt to:<a@example>\r\nRCPT TO:<b@example>\r\ndata\r\n";
    let data = b"..\r\n".repeat(260);
    let result = session(&[prefix.as_slice(), &data, b".\r\n"].concat(), true)?;
    assert!(result.complete);
    assert_eq!(
        checks(&result)?.get("smtp_data_candidate"),
        Some(&json!({"offset": prefix.len(), "length": data.len()}))
    );
    Ok(())
}

#[test]
fn ambiguous_or_unfinished_exchange_keeps_ftp_limit() -> Result<(), Box<dyn Error>> {
    let data = b"NOOP\r\n".repeat(257);
    for (prefix, suffix, fin) in [
        (b"EPSV\r\nRETR report\r\n".as_slice(), END, true),
        (b"EHLO relay.example\r\nDATA\r\n", END, true),
        (b"HELO relay.example\r\nMAIL FROM:<>\r\nDATA\r\n", END, true),
        (
            b"HELO relay.example\r\nMAIL FROM:<>\r\nRCPT TO:<>\r\nDATA\r\n",
            END,
            true,
        ),
        (ENVELOPE, b"QUIT\r\n", true),
        (ENVELOPE, b".\r\nRETR report\r\n", true),
        (ENVELOPE, b".broken\r\n.\r\nQUIT\r\n", true),
        (ENVELOPE, b"broken\n.\r\nQUIT\r\n", true),
        (ENVELOPE, END, false),
    ] {
        let result = session(&[prefix, &data, suffix].concat(), fin)?;
        assert!(!result.complete);
        assert!(!result.case.collection_complete());
        assert_eq!(
            checks(&result)?.pointer("/ftp/budget_impact"),
            Some(&json!("incomplete"))
        );
    }
    Ok(())
}
