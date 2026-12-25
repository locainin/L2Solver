use super::helpers::*;
use super::support::{
    TestResult, evtx_file, mft_record, put_u16, put_u32, put_u64, sysmon_event_xml, usn_record,
};
use l2_workbench::{
    endpoint::{
        EvtxBinXmlStatus, IoDirection, MAX_ENDPOINT_RECORDS, TraceMatchStatus as S,
        UsnFileReference, correlate_trace_with_capture, parse_event_xml, parse_evtx_envelope,
        parse_mft, parse_mft_reader, parse_strace, parse_usn_device_buffer, parse_usn_records,
        visit_mft_records,
    },
    sha256,
};
use std::{
    io::{Cursor, Read},
    net::{IpAddr, TcpListener},
    process::Command,
};

#[test]
fn usn_v2_v3_unsupported_and_errors() -> TestResult {
    let mut bytes = usn_record(false, 9, "alpha.bin")?;
    let first_len = u64::try_from(bytes.len())?;
    bytes.extend_from_slice(&usn_record(false, 8, "beta.bin")?);
    let rep = parse_usn_records(&bytes)?;
    let r0 = rep.records.first().ok_or("first USN missing")?;
    let r1 = rep.records.get(1).ok_or("second USN missing")?;
    assert_eq!((rep.records.len(), rep.nonmonotonic_usn_records), (2, 1));
    assert_eq!(
        (r0.file_name.as_str(), r0.usn, r0.source_range.offset),
        ("alpha.bin", 9, 0)
    );
    assert_eq!(
        (r1.source_range.offset, rep.source_length),
        (first_len, u64::try_from(bytes.len())?)
    );

    let mut trunc = usn_record(false, 1, "x")?;
    trunc.pop();
    let mut bad_name = usn_record(false, 1, "x")?;
    put_u16(&mut bad_name, 56, 500)?;
    assert!(parse_usn_records(&trunc).is_err() && parse_usn_records(&bad_name).is_err());

    let mut v3_buf = 44_u64.to_le_bytes().to_vec();
    v3_buf.extend_from_slice(&usn_record(true, 31, "x")?);
    let v3 = parse_usn_device_buffer(&v3_buf)?;
    let p = v3.records.first().ok_or("USN V3 missing")?;
    assert_eq!(
        (v3.next_usn, p.usn, p.source_range.offset),
        (Some(44), 31, 8)
    );
    assert_eq!(p.file_reference, UsnFileReference::V3(17));

    let mut unsup = vec![0_u8; 8];
    put_u32(&mut unsup, 0, 8)?;
    put_u16(&mut unsup, 4, 4)?;
    let rep = parse_usn_records(&unsup)?;
    assert!(!rep.complete && rep.records.is_empty() && rep.unsupported.len() == 1);
    assert_eq!(rep.unsupported.first().map(|i| i.major_version), Some(4));
    Ok(())
}

#[test]
fn mft_attributes_disagreements_and_malformed() -> TestResult {
    let rep = parse_mft(&mft_record(111)?)?;
    let rec = rep.records.first().ok_or("MFT record missing")?;
    let name = rec.file_names.first().ok_or("MFT name missing")?;
    assert_eq!(
        (rec.file_reference, rec.source_range.offset),
        ((1_u64 << 48) | 1, 0)
    );
    assert_eq!(name.name, "alpha.bin");
    assert!(rec.timestamps_differ_from_file_name && rep.timestamp_differences == 1);
    assert!(rep.limitations.iter().any(|t| t.contains("do not prove")));

    let mut noncreation = mft_record(100)?;
    put_u64(&mut noncreation, 88, 201)?;
    let rep = parse_mft(&noncreation)?;
    let rec = rep.records.first().ok_or("MFT record missing")?;
    assert!(rec.timestamps_differ_from_file_name && rep.timestamp_differences == 1);

    let mut bad_fixup = mft_record(100)?;
    put_u16(&mut bad_fixup, 510, 0x9999)?;
    let mut trunc = mft_record(100)?;
    trunc.pop();
    let mut overlap = mft_record(100)?;
    put_u16(&mut overlap, 20, 52)?;
    for broken in [bad_fixup, trunc, overlap] {
        assert!(parse_mft(&broken).is_err());
    }
    Ok(())
}

#[test]
fn mft_reader_and_visitor_ranges_and_errors() -> TestResult {
    let mut bytes = mft_record(100)?;
    let mut second = mft_record(101)?;
    put_u32(&mut second, 44, 2)?;
    bytes.extend_from_slice(&second);
    let sha = format!("sha256:{}", sha256(&bytes));

    let rep = parse_mft_reader(Cursor::new(bytes.as_slice()))?;
    let r1 = rep.records.get(1).ok_or("second MFT missing")?;
    assert_eq!(rep.source_sha256, sha);
    assert_eq!(rep.source_length, u64::try_from(bytes.len())?);
    assert_eq!(
        (r1.source_range.offset, r1.source_range.source.as_str()),
        (1024, sha.as_str())
    );
    assert!(rep.complete);
    let cut = bytes.len().checked_sub(1).ok_or("empty MFT")?;
    assert!(parse_mft_reader(Cursor::new(bytes.get(..cut).ok_or("range missing")?)).is_err());

    let mut streamed = Vec::new();
    let rep = visit_mft_records(&mut Cursor::new(bytes.as_slice()), |rec| {
        streamed.push(rec.clone());
        Ok(())
    })?;
    assert_eq!(rep.source_sha256, sha);
    assert_eq!(
        (rep.records_seen, rep.streamed_records, streamed.len()),
        (2, 2, 2)
    );
    assert!(rep.complete && rep.records.is_empty());
    let s1 = streamed.get(1).ok_or("second streamed MFT missing")?;
    assert_eq!(
        (s1.source_range.offset, s1.source_range.source.as_str()),
        (1024, sha.as_str())
    );

    let valid = mft_record(100)?;
    let (mut trunc, mut dup) = (valid.clone(), valid.clone());
    trunc.pop();
    dup.extend_from_slice(&valid);
    assert!(visit_mft_records(&mut Cursor::new(trunc), |_| Ok(())).is_err());
    assert!(visit_mft_records(&mut Cursor::new(dup), |_| Ok(())).is_err());
    let mut rw = RewritingReader {
        cursor: Cursor::new(valid),
        rewinds: 0,
    };
    assert!(visit_mft_records(&mut rw, |_| Ok(())).is_err());
    Ok(())
}

#[test]
fn mft_reader_retained_byte_budget() -> TestResult {
    let n = 16 * 1024 + 1;
    let source = many_mft_records(n)?;
    let rep = parse_mft_reader(Cursor::new(source.as_slice()))?;
    assert_eq!(
        (rep.records_seen, rep.source_length),
        (u64::try_from(n)?, u64::try_from(source.len())?)
    );
    assert_eq!(
        (rep.records.len(), rep.omitted_records, rep.complete),
        (n - 1, 1, false)
    );
    Ok(())
}

#[test]
fn mft_visitor_bounded_detail_limit() -> TestResult {
    let n = MAX_ENDPOINT_RECORDS
        .checked_add(1)
        .ok_or("count overflow")?;
    let source = many_mft_records(n)?;
    let last_num = u32::try_from(n)?;
    let (mut last_off, mut last_ref) = (None, None);
    let rep = visit_mft_records(&mut Cursor::new(source.as_slice()), |rec| {
        if rec.record_number == last_num {
            last_off = Some(rec.source_range.offset);
            last_ref = Some(rec.source_range.source.clone());
        }
        Ok(())
    })?;
    let expected_off = u64::try_from(MAX_ENDPOINT_RECORDS.checked_mul(1024).ok_or("overflow")?)?;
    assert_eq!(
        (rep.records_seen, rep.streamed_records),
        (u64::try_from(n)?, u64::try_from(n)?)
    );
    assert_eq!(
        (
            rep.omitted_records,
            rep.reference_checks_omitted,
            rep.complete
        ),
        (0, 1, false)
    );
    assert_eq!(
        (last_off, last_ref.as_deref()),
        (Some(expected_off), Some(rep.source_sha256.as_str()))
    );
    Ok(())
}

#[test]
fn exported_event_xml_and_evtx_envelope() -> TestResult {
    let xml = sysmon_event_xml();
    let rep = parse_event_xml(xml.as_bytes())?;
    let ev = rep.events.first().ok_or("event missing")?;
    let ch = ev
        .sysmon_time_change
        .as_ref()
        .ok_or("Sysmon Event 2 missing")?;
    assert_eq!(ev.provider.as_deref(), Some("Microsoft-Windows-Sysmon"));
    assert_eq!(
        (ev.event_id.as_deref(), ch.target_filename.as_str()),
        (Some("2"), "C:\\Temp\\alpha.bin")
    );
    assert_eq!(ch.previous_creation_time, "2025-01-01T00:00:00.0000000Z");
    assert_eq!(ch.creation_time, "2025-01-02T00:00:00.0000000Z");
    let off = usize::try_from(ev.source_range.offset)?;
    let len = usize::try_from(ev.source_range.length)?;
    let exact = xml.as_bytes().get(off..off + len).ok_or("bad XML range")?;
    assert!(exact.starts_with(b"<Event ") && exact.ends_with(b"</Event>"));
    assert!(rep.limitations.iter().any(|t| t.contains("authenticity")));
    assert!(parse_event_xml(b"<Events><Event><System><EventID>2</EventID></System>").is_err());
    let dup = xml.replace(
        "</EventData>",
        "<Data Name=\"Image\">second.exe</Data></EventData>",
    );
    assert!(parse_event_xml(dup.as_bytes()).is_err());

    let bytes = evtx_file()?;
    let rep = parse_evtx_envelope(&bytes)?;
    let rec = rep.records.first().ok_or("record envelope missing")?;
    assert_eq!(
        (rep.chunks.len(), rec.record_id, rec.filetime_ticks),
        (1, 7, 13)
    );
    assert_eq!(
        (rec.source_range.offset, rep.binxml_status),
        (4608, EvtxBinXmlStatus::NotParsed)
    );
    assert!(rep.limitations.iter().any(|t| t.contains("BinXML")));
    for (idx, truncate) in [(4632, false), (16, false), (0, true)] {
        let mut bad = bytes.clone();
        if truncate {
            bad.pop();
        } else {
            *bad.get_mut(idx).ok_or("EVTX byte missing")? ^= 1;
        }
        assert!(parse_evtx_envelope(&bad).is_err());
    }
    Ok(())
}

#[test]
fn strace_import_frames_and_truncated_bytes() -> TestResult {
    let line = b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x48\\x45\\x4c\\x4c\\x4f\", 5) = 5\n > /usr/lib/libc.so.6(send+0xa5) [0x12345]\n > /opt/app(+0x0) [0x45678]\n";
    let rep = parse_strace(line)?;
    let ev = rep.events.first().ok_or("I/O observation missing")?;
    let sock = ev.socket.as_ref().ok_or("socket tuple missing")?;
    assert_eq!(
        (ev.pid, ev.direction, ev.bytes.as_slice()),
        (Some(412), IoDirection::OutOfProcess, b"HELLO".as_slice())
    );
    assert_eq!(
        (sock.peer.address, sock.peer.port),
        ("198.51.100.20".parse::<IpAddr>()?, 443)
    );
    assert!(
        ev.source_range
            .length
            .checked_add(ev.source_range.offset)
            .is_some()
    );
    assert!(
        rep.limitations
            .iter()
            .any(|t| t.contains("function identity"))
    );
    let f = ev.frames.first().ok_or("stack frame missing")?;
    assert_eq!(
        (f.module.as_deref(), f.symbol.as_deref()),
        (Some("/usr/lib/libc.so.6"), Some("send"))
    );
    assert_eq!(
        (f.symbol_offset, f.instruction_pointer),
        (Some(0xa5), Some(0x12345))
    );
    assert_eq!(f.source_range.source, rep.source_sha256);

    let trunc = parse_strace(b"412 write(4, \"\\x41\\x42\"..., 8) = 8\n")?;
    let ev = trunc.events.first().ok_or("I/O observation missing")?;
    assert!(!ev.bytes_complete && ev.bytes == b"AB" && ev.direction == IoDirection::OutOfProcess);
    Ok(())
}

#[test]
fn strace_correlate_io_captured_packets() -> TestResult {
    // The parent only launches the test after a private scope has been proved
    #[cfg(target_os = "linux")]
    if !super::isolation::run_in_private_namespace()? {
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let capture_path = dir.path().join("owned-loopback.pcapng");
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    let mut capture = start_loopback_capture(&capture_path, port)?;
    let output = Command::new("strace")
        .args([
            "-f",
            "-qq",
            "-k",
            "-xx",
            "-s",
            "65535",
            "-yy",
            "-e",
            "trace=network",
            "--",
        ])
        .args(["python3", "-c", LOOPBACK_SCRIPT])
        .arg(port.to_string())
        .output()?;
    assert!(output.status.success());
    let (mut conn, _) = listener.accept()?;
    let mut received = Vec::new();
    conn.read_to_end(&mut received)?;
    assert_eq!(received, LOOPBACK_BYTES);
    let rep = parse_strace(&output.stderr)?;
    let ev = rep
        .events
        .iter()
        .find(|i| i.bytes == LOOPBACK_BYTES)
        .ok_or("write missing")?;
    assert!(
        ev.bytes_complete && ev.direction == IoDirection::OutOfProcess && !ev.frames.is_empty()
    );

    assert!(capture.0.wait()?.success());
    let (case, rec) = index_pcapng_packets(&std::fs::read(capture_path)?)?;
    let corr = correlate_trace_with_capture(&rep, &rec, &case, Some(capture_source_id(&case)?))
        .into_iter()
        .find(|i| i.trace_source_range == ev.source_range)
        .ok_or("trace correlation missing")?;
    assert_eq!(
        (corr.status, corr.candidate_count),
        (S::ExactUniqueMatch, 1)
    );
    assert_ne!(corr.captured_ranges, []);
    Ok(())
}
