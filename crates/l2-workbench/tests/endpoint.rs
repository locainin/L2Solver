use l2_capture::{CaptureMetadata, CapturedFrame, InterfaceId};
use l2_pcap::{CaptureLocator, CaptureSource};
use l2_workbench::endpoint::{
    EvtxBinXmlStatus, IoDirection, MAX_ENDPOINT_RECORDS, TraceCorrelation, TraceIoReport,
    TraceMatchStatus as S, UsnFileReference, correlate_trace_with_capture, parse_event_xml,
    parse_evtx_envelope, parse_mft, parse_mft_reader, parse_strace, parse_usn_device_buffer,
    parse_usn_records, visit_mft_records,
};
use l2_workbench::{
    evidence::{Case, SourceRange},
    reconstruction::{HandshakeStatus, ReconstructionReport, Reconstructor},
    sha256,
};
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Cursor, Read, Seek, SeekFrom},
    net::{IpAddr, TcpListener},
    path::Path,
    process::{Child, Command, Stdio},
};
use support::{
    ALT_CLIENT_IP, ALT_SERVER_IP, ALT_UDP_FLOW, CLIENT_IP, FixtureError, IPV6_CLIENT, IPV6_SERVER,
    SERVER_IP, TestResult, UDP_FLOW, evtx_file, hex_escape, mft_record, put_u16, put_u32, put_u64,
    strace_sendto_line, sysmon_event_xml, usn_record,
};

#[path = "endpoint/capture.rs"]
mod capture;
#[path = "endpoint/event_xml.rs"]
mod event_xml;
#[cfg(target_os = "linux")]
#[path = "endpoint/isolation.rs"]
mod isolation;
#[path = "endpoint/strace.rs"]
mod strace;
#[path = "endpoint/support.rs"]
mod support;
#[path = "endpoint/trace_completeness.rs"]
mod trace_completeness;
#[path = "endpoint/trace_match.rs"]
mod trace_match;
#[path = "endpoint/trace_perf.rs"]
mod trace_perf;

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
    if !isolation::run_in_private_namespace()? {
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
        .args(["/usr/bin/python3", "-c", LOOPBACK_SCRIPT])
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

const LOOPBACK_BYTES: &[u8] = b"owned-loopback-fixture";
const LOOPBACK_SCRIPT: &str = "import socket,sys; client=socket.create_connection(('127.0.0.1', int(sys.argv[1]))); client.sendall(b'owned-loopback-fixture'); client.close()";

struct CaptureProcess(Child);

impl Drop for CaptureProcess {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn start_loopback_capture(path: &Path, port: u16) -> TestResult<CaptureProcess> {
    let filter = format!("tcp and host 127.0.0.1 and port {port}");
    // The default PCAPNG format works across the supported dumpcap releases
    let mut capture = CaptureProcess(
        Command::new("dumpcap")
            .args(["-i", "lo", "-p", "-f", &filter, "-c", "5", "-w"])
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let stderr = capture.0.stderr.as_mut().ok_or("dumpcap stderr missing")?;
    let mut ready = String::new();
    BufReader::new(stderr).read_line(&mut ready)?;
    if !ready.contains("Capturing on") || !ready.contains("lo") {
        return Err(format!("dumpcap did not start capture: {ready}").into());
    }
    Ok(capture)
}

fn index_pcapng_packets(bytes: &[u8]) -> TestResult<(Case, ReconstructionReport)> {
    let mut reader = CaptureSource::new(Cursor::new(bytes))?;
    let mut case = Case::new();
    let len = u64::try_from(bytes.len())?;
    let src = case.add_source(
        "owned-loopback.pcapng",
        "capture",
        len,
        &sha256(bytes),
        None,
    )?;
    let mut rec = Reconstructor::new();
    let mut packet = 0_u32;
    while let Some(frame) = reader.next_packet()? {
        packet = packet.checked_add(1).ok_or("packet number overflow")?;
        rec.observe(packet, &frame)?;
        let Some(CaptureLocator::PcapNg { data_offset, .. }) = frame.metadata().locator() else {
            return Err("PCAPNG packet source range missing".into());
        };
        add_packet_node(&mut case, &src, packet, data_offset, frame.bytes())?;
    }
    if packet == 0 {
        return Err("loopback capture contains no packet records".into());
    }
    Ok((case, rec.finish_for_source(&src, u64::from(packet))?))
}

#[test]
fn trace_tcp_exact_repeated_and_matches() -> TestResult {
    let (case, rec) = synthetic_capture(false)?;
    let src = capture_source_id(&case)?;
    let exact = check_tcp(&rec, &case, Some(src), b"HELLO", S::ExactUniqueMatch, 1)?;
    assert_eq!(exact.captured_ranges.first().map(|r| r.packet), Some(4));
    check_tcp(&rec, &case, Some(src), b"NO", S::BytesNotObserved, 0)?;

    let mut frames = synthetic_tcp_frames(true)?;
    frames.push(client_tcp(111, 0x18, b"HELLO")?);
    let (case, rec, src) = frames_case("repeated.pcap", &frames, 1)?;
    assert_eq!(
        check_tcp(&rec, &case, Some(&src), b"HELLO", S::Ambiguous, 3)?.captured_ranges,
        []
    );

    let mut frames = synthetic_tcp_frames(false)?;
    frames.push(client_tcp(106, 0x18, b"AAAAA")?);
    let (case, rec, src) = frames_case("tcp-match.pcap", &frames, 1)?;
    for &(needle, count, status) in &[
        (b"AAA".as_slice(), 3, S::Ambiguous),
        (b"AA", 4, S::Ambiguous),
        (b"A", 5, S::Ambiguous),
        (b"AAAAA", 1, S::ExactUniqueMatch),
        (b"Z", 0, S::BytesNotObserved),
        (b"AAAAAA", 0, S::BytesNotObserved),
    ] {
        let res = check_tcp(&rec, &case, Some(&src), needle, status, count)?;
        if status == S::ExactUniqueMatch {
            assert_eq!(res.captured_ranges.first().map(|r| r.packet), Some(5));
        }
    }
    Ok(())
}

#[test]
fn trace_tcp_gaps_splits_and_overflow() -> TestResult {
    let mut gap = tcp_handshake_frames()?;
    gap.extend([client_tcp(101, 0x18, b"AB")?, client_tcp(105, 0x18, b"CD")?]);
    let (case, rec, src) = frames_case("tcp-gap.pcap", &gap, 1)?;
    check_tcp(&rec, &case, Some(&src), b"BC", S::CaptureIncomplete, 0)?;

    let mut split = tcp_handshake_frames()?;
    split.extend([client_tcp(101, 0x18, b"AB")?, client_tcp(103, 0x18, b"CD")?]);
    let (case, rec, src) = frames_case("split-ranges.pcap", &split, 1)?;
    let res = check_tcp(&rec, &case, Some(&src), b"ABCD", S::ExactUniqueMatch, 1)?;
    let off = |n: usize| -> TestResult<u64> {
        let sum: usize = split.iter().take(n).map(|f| f.bytes().len()).sum();
        Ok(u64::try_from(
            sum.checked_add(54).ok_or("offset overflow")?,
        )?)
    };
    let ranges: Vec<_> = res
        .captured_ranges
        .iter()
        .map(|r| (r.source.as_str(), r.packet, r.offset, r.length))
        .collect();
    assert_eq!(
        ranges,
        vec![(src.as_str(), 4, off(3)?, 2), (src.as_str(), 5, off(4)?, 2)]
    );

    let (case, mut rec) = synthetic_capture(false)?;
    let src = capture_source_id(&case)?;
    for (span_off, cases) in [
        (
            usize::MAX - 1,
            vec![
                (b"H".as_slice(), 1, S::CaptureProvenanceUnavailable),
                (b"E", 0, S::Ambiguous),
                (b"Z", 0, S::BytesNotObserved),
            ],
        ),
        (
            usize::MAX - 3,
            vec![(b"LL".as_slice(), 0, S::Ambiguous), (b"L", 1, S::Ambiguous)],
        ),
    ] {
        rec.sessions
            .first_mut()
            .and_then(|s| s.directions.first_mut())
            .and_then(|d| d.coverage.as_mut())
            .and_then(|c| c.spans.iter_mut().find(|s| s.bytes.is_some()))
            .ok_or("observed TCP span missing")?
            .offset = span_off;
        for (needle, count, status) in cases {
            check_tcp(&rec, &case, Some(src), needle, status, count)?;
        }
    }
    Ok(())
}

#[test]
fn trace_udp_overlap_and_single_byte_matches() -> TestResult {
    for &(payload, needle, count, status) in &[
        (
            b"ABABABABABA".as_slice(),
            b"ABABA".as_slice(),
            4,
            S::Ambiguous,
        ),
        (b"ABACABACABABACABAC", b"ABAC", 4, S::Ambiguous),
        (b"UNIQUE", b"UNIQUE", 1, S::ExactUniqueMatch),
        (b"SHORT", b"LONGER", 0, S::BytesNotObserved),
    ] {
        let (case, rec, src) = frames_case("overlap.pcap", &[client_udp(payload)?], 1)?;
        check_udp(&rec, &case, Some(&src), UDP_FLOW, needle, status, count)?;
    }

    let (case, rec, src) = frames_case("byte-match.pcap", &[client_udp(b"AZA")?], 1)?;
    for &(needle, status, count, offset) in &[
        (b"Z".as_slice(), S::ExactUniqueMatch, 1, Some(43)),
        (b"A", S::Ambiguous, 2, None),
        (b"Q", S::BytesNotObserved, 0, None),
    ] {
        let res = check_udp(&rec, &case, Some(&src), UDP_FLOW, needle, status, count)?;
        assert_eq!(res.captured_ranges.first().map(|r| r.offset), offset);
    }

    let (case, rec, src) = frames_case(
        "byte-messages.pcap",
        &[client_udp(b"Z")?, client_udp(b"Z")?],
        1,
    )?;
    check_udp(&rec, &case, Some(&src), UDP_FLOW, b"Z", S::Ambiguous, 2)?;
    Ok(())
}

#[test]
fn trace_duplicate_and_unusable_events() -> TestResult {
    let (case, rec, src) = frames_case("duplicates.pcap", &[client_udp(b"HELLOWORLD")?], 1)?;
    let l1 = strace_sendto_line(UDP_FLOW, b"HELLO");
    let l2 = strace_sendto_line(UDP_FLOW, b"WORLD");
    let l3 = strace_sendto_line("192.0.2.10:40000->198.51.100.20:54", b"HELLO");
    let trace_bytes: Vec<u8> = [&l1, &l2, &l3, &l1, &l2]
        .into_iter()
        .flatten()
        .copied()
        .collect();
    let trace = parse_strace(&trace_bytes)?;
    let corrs = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    let (c0, c1, c2) = (
        corrs.first().ok_or("c0")?,
        corrs.get(1).ok_or("c1")?,
        corrs.get(2).ok_or("c2")?,
    );
    assert_eq!(
        (
            c0.status,
            c0.candidate_count,
            c0.captured_ranges.first().map(|r| r.packet)
        ),
        (S::ExactUniqueMatch, 1, Some(1))
    );
    assert_eq!((c1.status, c1.candidate_count), (S::ExactUniqueMatch, 1));
    assert_ne!(c0.captured_ranges, c1.captured_ranges);
    assert_eq!((c2.status, c2.candidate_count), (S::NoMatchingFlow, 0));
    for (ev, c) in trace.events.iter().zip(&corrs) {
        assert_eq!(c.trace_source_range, ev.source_range);
    }
    assert_same_except_trace_range(c0, corrs.get(3).ok_or("c3")?);
    assert_same_except_trace_range(c1, corrs.get(4).ok_or("c4")?);

    let (case, rec, src) = frames_case("unusable.pcap", &[client_udp(b"HELLO")?], 1)?;
    let mut trace = trace_sendto(UDP_FLOW, b"HELLO")?;
    let valid = trace.events.first().ok_or("event missing")?.clone();
    let (mut inc, mut empty, mut nosock, mut rep) =
        (valid.clone(), valid.clone(), valid.clone(), valid.clone());
    inc.bytes_complete = false;
    empty.bytes.clear();
    nosock.socket = None;
    for (i, ev) in [&mut inc, &mut empty, &mut nosock, &mut rep]
        .into_iter()
        .enumerate()
    {
        ev.source_range.offset = u64::try_from(i + 1)?.saturating_mul(100);
    }
    trace.events = vec![valid, inc, empty, nosock, rep];
    let corrs = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    let statuses: Vec<_> = corrs.iter().map(|c| c.status).collect();
    assert_eq!(
        statuses,
        [
            S::ExactUniqueMatch,
            S::IncompleteTraceBytes,
            S::NoTransferredBytes,
            S::FlowUnavailable,
            S::ExactUniqueMatch
        ]
    );
    for (ev, c) in trace.events.iter().zip(&corrs) {
        assert_eq!(c.trace_source_range, ev.source_range);
    }
    assert!(
        corrs
            .iter()
            .skip(1)
            .take(3)
            .all(|c| c.candidate_count == 0 && c.captured_ranges.is_empty())
    );
    assert_same_except_trace_range(corrs.first().ok_or("first")?, corrs.last().ok_or("last")?);
    Ok(())
}

#[test]
fn trace_index_boundary() -> TestResult {
    let mut frames: Vec<_> = (0_u16..31)
        .map(|o| udp_frame(CLIENT_IP, SERVER_IP, 40_000 + o, 53, b"MATCH"))
        .collect::<Result<_, _>>()?;
    frames.push(udp6_frame(IPV6_CLIENT, IPV6_SERVER, 40_000, 53, b"MATCH")?);
    frames.push(client_udp(b"MATCH")?);
    let (case, rec, src) = frames_case("indexed.pcap", &frames, 1)?;
    let mut buf = (0_u16..31).fold(Vec::new(), |mut b, o| {
        let ep = format!("192.0.2.10:{}->198.51.100.20:53", 40_000 + o);
        b.extend_from_slice(&strace_sendto_line(&ep, b"MATCH"));
        b
    });
    buf.extend_from_slice(&strace_sendto_line(
        "[2001:db8::1]:40000->[2001:db8::2]:53",
        b"MATCH",
    ));
    let trace = parse_strace(&buf)?;
    let mut below = trace.clone();
    below.events.pop().ok_or("event missing")?;
    let unindexed = correlate_trace_with_capture(&below, &rec, &case, Some(&src));
    let corrs = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    assert_eq!(
        unindexed.as_slice(),
        corrs.get(..31).ok_or("indexed missing")?
    );
    assert_eq!(corrs.len(), 32);
    for (idx, c) in corrs.iter().enumerate() {
        if idx == 0 {
            assert_eq!((c.status, c.candidate_count), (S::Ambiguous, 2));
            assert_eq!(c.captured_ranges, []);
            continue;
        }
        let r = c.captured_ranges.first().ok_or("range missing")?;
        let (pkt, off) = if idx == 31 {
            (32, 31 * 47 + 62)
        } else {
            (idx + 1, idx * 47 + 42)
        };
        assert_eq!((c.status, c.candidate_count), (S::ExactUniqueMatch, 1));
        assert_eq!(
            (r.packet, r.offset, r.length),
            (u64::try_from(pkt)?, u64::try_from(off)?, 5)
        );
        assert_eq!(r.source, src);
        assert_eq!(
            c.trace_source_range,
            trace.events.get(idx).ok_or("event missing")?.source_range
        );
    }
    Ok(())
}

#[test]
fn trace_tcp_index() -> TestResult {
    let (mut frames, mut trace_bytes) = (Vec::new(), Vec::new());
    for flow in 0_u16..16 {
        let (port, ob, ib) = (
            40_000 + flow,
            0x80 + u8::try_from(flow)?,
            0xa0 + u8::try_from(flow)?,
        );
        frames.extend([
            tcp_frame(CLIENT_IP, SERVER_IP, port, 443, 100, 0x02, b"")?,
            tcp_frame(SERVER_IP, CLIENT_IP, 443, port, 500, 0x12, b"")?,
            tcp_frame(CLIENT_IP, SERVER_IP, port, 443, 101, 0x10, b"")?,
            tcp_frame(CLIENT_IP, SERVER_IP, port, 443, 101, 0x18, &[ob])?,
            tcp_frame(SERVER_IP, CLIENT_IP, 443, port, 501, 0x18, &[ib])?,
        ]);
        trace_bytes.extend_from_slice(&strace_tcp_flow(
            IoDirection::OutOfProcess,
            port,
            443,
            &[ob],
        ));
        trace_bytes.extend_from_slice(&strace_tcp_flow(IoDirection::IntoProcess, port, 443, &[ib]));
    }
    trace_bytes.extend_from_slice(&strace_tcp_bytes(IoDirection::OutOfProcess, 444, &[0x80]));
    let (case, mut rec, src) = frames_case("indexed-tcp.pcap", &frames, 1)?;
    let trace = parse_strace(&trace_bytes)?;
    let corrs = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    assert_eq!(corrs.len(), 33);
    for (idx, c) in corrs
        .get(..32)
        .ok_or("TCP corrs missing")?
        .iter()
        .enumerate()
    {
        let pkt = idx / 2 * 5 + if idx % 2 == 0 { 4 } else { 5 };
        assert_eq!((c.status, c.candidate_count), (S::ExactUniqueMatch, 1));
        assert_eq!(
            c.captured_ranges.first().map(|r| r.packet),
            Some(u64::try_from(pkt)?)
        );
    }
    let missing = corrs.get(32).ok_or("missing-flow missing")?;
    assert_eq!(
        (missing.status, missing.candidate_count),
        (S::NoMatchingFlow, 0)
    );

    assert_eq!(rec.sessions.len(), 16);
    for session in &mut rec.sessions {
        session.handshake.status = HandshakeStatus::Ambiguous;
    }
    let amb = correlate_trace_with_capture(&trace, &rec, &case, Some(&src));
    assert!(
        amb.get(..32)
            .ok_or("amb missing")?
            .iter()
            .all(|c| c.status == S::Ambiguous
                && c.candidate_count == 1
                && c.captured_ranges.is_empty())
    );
    assert_eq!(
        amb.get(32).ok_or("amb32 missing")?.status,
        S::CaptureIncomplete
    );
    Ok(())
}

#[test]
fn trace_ambiguity_provenance_and_incomplete() -> TestResult {
    let (case, mut rec) = synthetic_capture(false)?;
    rec.sessions
        .first_mut()
        .ok_or("session missing")?
        .generation_ambiguous = true;
    let res = check_tcp(
        &rec,
        &case,
        Some(capture_source_id(&case)?),
        b"HELLO",
        S::Ambiguous,
        1,
    )?;
    assert_eq!(res.captured_ranges, []);

    let frames = [
        client_tcp(100, 0x02, b"")?,
        client_tcp(100, 0x02, b"HELLO")?,
        tcp_frame_with_ack(500, 101)?,
        tcp_frame_with_ack(500, 106)?,
    ];
    let (case, rec, src) = frames_case("ambiguous-handshake.pcap", &frames, 1)?;
    let sess = rec.sessions.first().ok_or("missing session")?;
    assert_eq!(sess.handshake.status, HandshakeStatus::Ambiguous);
    assert!(!sess.generation_ambiguous && sess.directions.iter().all(|s| !s.sequence_ambiguous));
    assert_eq!(
        check_tcp(&rec, &case, Some(&src), b"HELLO", S::Ambiguous, 1)?.captured_ranges,
        []
    );

    let frames = synthetic_tcp_frames(false)?;
    let raw: Vec<u8> = frames
        .iter()
        .flat_map(|f| f.bytes().iter().copied())
        .collect();
    let mut case = Case::new();
    let len = u64::try_from(raw.len())?;
    let src = case.add_source(
        "missing-provenance.pcap",
        "capture",
        len,
        &sha256(&raw),
        None,
    )?;
    let rec = reconstruct(&frames, &src)?;
    let res = check_tcp(
        &rec,
        &case,
        Some(&src),
        b"HELLO",
        S::CaptureProvenanceUnavailable,
        1,
    )?;
    assert_eq!(res.captured_ranges, []);

    let (case, mut rec) = synthetic_capture(false)?;
    rec.complete = false;
    let res = check_tcp(
        &rec,
        &case,
        Some(capture_source_id(&case)?),
        b"HELLO",
        S::CaptureIncomplete,
        1,
    )?;
    assert_eq!(res.captured_ranges.first().map(|r| r.packet), Some(4));
    Ok(())
}

#[test]
fn trace_source_scoping() -> TestResult {
    let (case, rec, src_a, src_b) = two_source_udp_case(b"HELLO")?;
    check_udp(
        &rec,
        &case,
        None,
        UDP_FLOW,
        b"HELLO",
        S::ExactUniqueMatch,
        1,
    )?;
    let exact = check_udp(
        &rec,
        &case,
        Some(&src_a),
        UDP_FLOW,
        b"HELLO",
        S::ExactUniqueMatch,
        1,
    )?;
    let r = exact.captured_ranges.first().ok_or("range missing")?;
    assert_eq!((r.source.as_str(), r.offset), (src_a.as_str(), 42));

    check_udp(
        &rec,
        &case,
        Some(&src_b),
        ALT_UDP_FLOW,
        b"WORLD",
        S::CaptureProvenanceUnavailable,
        0,
    )?;
    check_udp(
        &rec,
        &case,
        Some(&src_b),
        UDP_FLOW,
        b"HELLO",
        S::CaptureProvenanceUnavailable,
        0,
    )?;
    let (case, rec, _, src_b) = two_source_udp_case(b"HELLOHELLO")?;
    check_udp(
        &rec,
        &case,
        Some(&src_b),
        UDP_FLOW,
        b"HELLO",
        S::CaptureProvenanceUnavailable,
        0,
    )?;
    Ok(())
}

fn check_tcp(
    rec: &ReconstructionReport,
    case: &Case,
    src: Option<&str>,
    needle: &[u8],
    status: S,
    count: u64,
) -> TestResult<TraceCorrelation> {
    let trace = parse_strace(&strace_tcp_bytes(IoDirection::OutOfProcess, 443, needle))?;
    let res = first_match(&trace, rec, case, src)?;
    assert_eq!(
        (res.status, res.candidate_count),
        (status, count),
        "needle {needle:?}"
    );
    Ok(res)
}

fn check_udp(
    rec: &ReconstructionReport,
    case: &Case,
    src: Option<&str>,
    flow: &str,
    needle: &[u8],
    status: S,
    count: u64,
) -> TestResult<TraceCorrelation> {
    let res = first_match(&trace_sendto(flow, needle)?, rec, case, src)?;
    assert_eq!(
        (res.status, res.candidate_count),
        (status, count),
        "needle {needle:?}"
    );
    Ok(res)
}

fn assert_same_except_trace_range(expected: &TraceCorrelation, actual: &TraceCorrelation) {
    let mut normalized = expected.clone();
    normalized.trace_source_range = actual.trace_source_range.clone();
    assert_eq!(&normalized, actual);
}

fn two_source_udp_case(payload: &[u8]) -> TestResult<(Case, ReconstructionReport, String, String)> {
    let mut case = Case::new();
    let frame_a = client_udp(payload)?;
    let frame_b = udp_frame(ALT_CLIENT_IP, ALT_SERVER_IP, 41_000, 53, b"WORLD")?;
    let src_a = add_packet_source(&mut case, "source-a.pcap", 1, &frame_a)?;
    let src_b = add_packet_source(&mut case, "source-b.pcap", 1, &frame_b)?;
    Ok((case, reconstruct(&[frame_a], &src_a)?, src_a, src_b))
}

fn first_match(
    trace: &TraceIoReport,
    rec: &ReconstructionReport,
    case: &Case,
    src: Option<&str>,
) -> TestResult<TraceCorrelation> {
    correlate_trace_with_capture(trace, rec, case, src)
        .into_iter()
        .next()
        .ok_or_else(|| "correlation missing".into())
}

fn trace_sendto(endpoints: &str, payload: &[u8]) -> TestResult<TraceIoReport> {
    Ok(parse_strace(&strace_sendto_line(endpoints, payload))?)
}

fn strace_tcp_bytes(direction: IoDirection, peer_port: u16, payload: &[u8]) -> Vec<u8> {
    strace_tcp_flow(direction, 40_000, peer_port, payload)
}

fn strace_tcp_flow(
    direction: IoDirection,
    local_port: u16,
    peer_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let sc = match direction {
        IoDirection::IntoProcess => "read",
        IoDirection::OutOfProcess => "write",
    };
    let (n, esc) = (payload.len(), hex_escape(payload));
    format!("412 {sc}(4<TCP:[192.0.2.10:{local_port}->198.51.100.20:{peer_port}]>, \"{esc}\", {n}) = {n}\n").into_bytes()
}

fn tcp_hello_trace() -> TestResult<TraceIoReport> {
    Ok(parse_strace(&strace_tcp_bytes(
        IoDirection::OutOfProcess,
        443,
        b"HELLO",
    ))?)
}

fn capture_source_id(case: &Case) -> TestResult<&str> {
    case.sources()
        .first()
        .map(|s| s.id.as_str())
        .ok_or_else(|| "capture source missing".into())
}

fn synthetic_capture(duplicate: bool) -> TestResult<(Case, ReconstructionReport)> {
    let frames = synthetic_tcp_frames(duplicate)?;
    let (case, rec, _) = frames_case("controlled.pcap", &frames, 1)?;
    Ok((case, rec))
}

fn frames_case(
    label: &str,
    frames: &[CapturedFrame],
    first_record: u32,
) -> TestResult<(Case, ReconstructionReport, String)> {
    let (case, source) = case_for_frames(label, frames, first_record)?;
    Ok((case, reconstruct(frames, &source)?, source))
}

fn reconstruct(frames: &[CapturedFrame], source: &str) -> TestResult<ReconstructionReport> {
    let mut rec = Reconstructor::new();
    for (idx, frame) in frames.iter().enumerate() {
        rec.observe(u32::try_from(idx + 1)?, frame)?;
    }
    Ok(rec.finish_for_source(source, u64::try_from(frames.len())?)?)
}

fn case_for_frames(
    label: &str,
    frames: &[CapturedFrame],
    first_record: u32,
) -> TestResult<(Case, String)> {
    let raw: Vec<u8> = frames
        .iter()
        .flat_map(|f| f.bytes().iter().copied())
        .collect();
    let mut case = Case::new();
    let src = case.add_source(
        label,
        "capture",
        u64::try_from(raw.len())?,
        &sha256(&raw),
        None,
    )?;
    let mut offset = 0_u64;
    for (idx, frame) in frames.iter().enumerate() {
        let pkt = first_record
            .checked_add(u32::try_from(idx)?)
            .ok_or("packet overflow")?;
        add_packet_node(&mut case, &src, pkt, offset, frame.bytes())?;
        offset = offset
            .checked_add(u64::try_from(frame.bytes().len())?)
            .ok_or("offset overflow")?;
    }
    Ok((case, src))
}

fn add_packet_node(case: &mut Case, src: &str, pkt: u32, offset: u64, bytes: &[u8]) -> TestResult {
    let range = SourceRange {
        source: src.to_owned(),
        packet: Some(u64::from(pkt)),
        offset,
        length: u64::try_from(bytes.len())?,
    };
    case.add_bytes_node(
        "packet",
        bytes,
        vec![range],
        json!({"record": pkt, "captured_length": bytes.len()}),
    )?;
    Ok(())
}

fn add_packet_source(
    case: &mut Case,
    label: &str,
    pkt: u32,
    frame: &CapturedFrame,
) -> TestResult<String> {
    let len = u64::try_from(frame.bytes().len())?;
    let src = case.add_source(label, "capture", len, &sha256(frame.bytes()), None)?;
    add_packet_node(case, &src, pkt, 0, frame.bytes())?;
    Ok(src)
}

fn synthetic_tcp_frames(duplicate: bool) -> TestResult<Vec<CapturedFrame>> {
    let mut frames = tcp_handshake_frames()?;
    frames.push(client_tcp(101, 0x18, b"HELLO")?);
    if duplicate {
        frames.push(client_tcp(106, 0x18, b"HELLO")?);
    }
    Ok(frames)
}

fn tcp_handshake_frames() -> TestResult<Vec<CapturedFrame>> {
    Ok(vec![
        client_tcp(100, 0x02, b"")?,
        tcp_frame(SERVER_IP, CLIENT_IP, 443, 40_000, 500, 0x12, b"")?,
        client_tcp(101, 0x10, b"")?,
    ])
}

fn raw_frame(bytes: Vec<u8>) -> TestResult<CapturedFrame> {
    let len = u32::try_from(bytes.len())?;
    let iface = InterfaceId {
        section: 0,
        index: 0,
    };
    Ok(CapturedFrame::new(
        bytes,
        CaptureMetadata::unknown(iface, len),
    )?)
}

fn ipv4_frame(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    flags: u16,
    body: &[u8],
) -> TestResult<CapturedFrame> {
    let ([l0, l1], [f0, f1]) = (
        u16::try_from(20 + body.len())?.to_be_bytes(),
        flags.to_be_bytes(),
    );
    let mut b = vec![
        2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0, l0, l1, 0, 42, f0, f1, 64, proto, 0, 0,
    ];
    for part in [src.as_slice(), dst.as_slice(), body] {
        b.extend_from_slice(part);
    }
    raw_frame(b)
}

fn client_tcp(seq: u32, flags: u8, payload: &[u8]) -> TestResult<CapturedFrame> {
    tcp_frame(CLIENT_IP, SERVER_IP, 40_000, 443, seq, flags, payload)
}

fn tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sp: u16,
    dp: u16,
    seq: u32,
    flags: u8,
    data: &[u8],
) -> TestResult<CapturedFrame> {
    let ([s0, s1], [d0, d1], [q0, q1, q2, q3]) =
        (sp.to_be_bytes(), dp.to_be_bytes(), seq.to_be_bytes());
    let mut body = vec![
        s0, s1, d0, d1, q0, q1, q2, q3, 0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0,
    ];
    body.extend_from_slice(data);
    ipv4_frame(src, dst, 6, 0, &body)
}

fn tcp_frame_with_ack(seq: u32, ack: u32) -> TestResult<CapturedFrame> {
    let frame = tcp_frame(SERVER_IP, CLIENT_IP, 443, 40_000, seq, 0x12, b"")?;
    let mut bytes = frame.bytes().to_vec();
    bytes
        .get_mut(42..46)
        .ok_or("missing TCP ack")?
        .copy_from_slice(&ack.to_be_bytes());
    Ok(CapturedFrame::new(bytes, frame.metadata().clone())?)
}

fn client_udp(payload: &[u8]) -> TestResult<CapturedFrame> {
    udp_frame(CLIENT_IP, SERVER_IP, 40_000, 53, payload)
}

fn udp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    sp: u16,
    dp: u16,
    data: &[u8],
) -> TestResult<CapturedFrame> {
    let ([s0, s1], [d0, d1], [l0, l1]) = (
        sp.to_be_bytes(),
        dp.to_be_bytes(),
        u16::try_from(8 + data.len())?.to_be_bytes(),
    );
    let mut body = vec![s0, s1, d0, d1, l0, l1, 0, 0];
    body.extend_from_slice(data);
    ipv4_frame(src, dst, 17, 0, &body)
}

fn udp6_frame(
    src: [u8; 16],
    dst: [u8; 16],
    sp: u16,
    dp: u16,
    data: &[u8],
) -> TestResult<CapturedFrame> {
    let ([s0, s1], [d0, d1], [l0, l1]) = (
        sp.to_be_bytes(),
        dp.to_be_bytes(),
        u16::try_from(8 + data.len())?.to_be_bytes(),
    );
    let mut b = vec![
        2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd, 0x60, 0, 0, 0, l0, l1, 17, 64,
    ];
    for part in [
        src.as_slice(),
        dst.as_slice(),
        &[s0, s1, d0, d1, l0, l1, 0, 0],
        data,
    ] {
        b.extend_from_slice(part);
    }
    raw_frame(b)
}

struct RewritingReader {
    cursor: Cursor<Vec<u8>>,
    rewinds: u8,
}

impl Read for RewritingReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.cursor.read(buffer)
    }
}

impl Seek for RewritingReader {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        if pos == SeekFrom::Start(0) {
            self.rewinds = self.rewinds.saturating_add(1);
            if self.rewinds == 2
                && let Some(slot) = self.cursor.get_mut().get_mut(44..48)
            {
                slot.copy_from_slice(&2_u32.to_le_bytes());
            }
        }
        self.cursor.seek(pos)
    }
}

fn many_mft_records(count: usize) -> Result<Vec<u8>, FixtureError> {
    let cap = count
        .checked_mul(1024)
        .ok_or(FixtureError("MFT overflow"))?;
    let mut source = Vec::with_capacity(cap);
    for n in 1..=count {
        let mut rec = mft_record(u64::try_from(n)?)?;
        put_u32(&mut rec, 44, u32::try_from(n)?)?;
        source.extend_from_slice(&rec);
    }
    Ok(source)
}
