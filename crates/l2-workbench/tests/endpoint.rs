use l2_capture::{CaptureMetadata, CapturedFrame, InterfaceId};
use l2_pcap::{CaptureLocator, CaptureSource};
use l2_workbench::endpoint::{
    EvtxBinXmlStatus, IoDirection, MAX_ENDPOINT_RECORDS, MftVisitError, TraceMatchStatus,
    UsnFileReference, correlate_trace_with_capture, parse_event_xml, parse_evtx_envelope,
    parse_mft, parse_mft_reader, parse_strace, parse_usn_device_buffer, parse_usn_records,
    visit_mft_records,
};
use l2_workbench::{
    evidence::{Case, SourceRange},
    reconstruction::{HandshakeStatus, ReconstructionReport, Reconstructor},
    sha256,
};
#[path = "endpoint/capture.rs"]
mod capture;
#[path = "endpoint/event_xml.rs"]
mod event_xml;
#[cfg(target_os = "linux")]
#[path = "endpoint/isolation.rs"]
mod isolation;
#[path = "endpoint/support.rs"]
mod support;
#[path = "endpoint/trace_completeness.rs"]
mod trace_completeness;
#[path = "endpoint/trace_match.rs"]
mod trace_match;
#[path = "endpoint/trace_perf.rs"]
mod trace_perf;

use serde_json::json;
use std::{
    error::Error,
    io::{BufRead, BufReader, Cursor, Read, Seek, SeekFrom},
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
};
use support::{
    FixtureError, evtx_file, mft_record, put_u16, put_u32, put_u64, strace_sendto_line,
    sysmon_event_xml, usn_v2_record, usn_v3_record,
};

#[test]
fn usn_raw_ranges_nonmonotonic_values() -> Result<(), Box<dyn Error>> {
    let first_record = usn_v2_record(9, "alpha.bin")?;
    let first_record_length = u64::try_from(first_record.len())?;
    let mut bytes = first_record;
    bytes.extend_from_slice(&usn_v2_record(8, "beta.bin")?);

    let report = parse_usn_records(&bytes)?;
    let first = report.records.first().ok_or("first USN record missing")?;
    let second = report.records.get(1).ok_or("second USN record missing")?;

    assert_eq!(report.records.len(), 2);
    assert_eq!(first.file_name, "alpha.bin");
    assert_eq!(first.usn, 9);
    assert_eq!(first.source_range.offset, 0);
    assert_eq!(second.source_range.offset, first_record_length);
    assert_eq!(report.nonmonotonic_usn_records, 1);
    assert_eq!(report.source_length, u64::try_from(bytes.len())?);
    Ok(())
}

#[test]
fn usn_truncation_inconsistent_name_ranges() -> Result<(), Box<dyn Error>> {
    let mut truncated = usn_v2_record(1, "x")?;
    truncated.pop();
    assert!(parse_usn_records(&truncated).is_err());

    let mut invalid_name = usn_v2_record(1, "x")?;
    put_u16(&mut invalid_name, 56, 500)?;
    assert!(parse_usn_records(&invalid_name).is_err());
    Ok(())
}

#[test]
fn usn_v3_reference_width_prefix() -> Result<(), Box<dyn Error>> {
    let mut buffer = 44_u64.to_le_bytes().to_vec();
    let record = usn_v3_record(31, "x")?;
    buffer.extend_from_slice(&record);
    let report = parse_usn_device_buffer(&buffer)?;
    let parsed = report.records.first().ok_or("USN V3 record missing")?;

    assert_eq!(report.next_usn, Some(44));
    assert_eq!(parsed.usn, 31);
    assert_eq!(parsed.file_reference, UsnFileReference::V3(17));
    assert_eq!(parsed.source_range.offset, 8);
    Ok(())
}

#[test]
fn unsupported_usn_without_file_events() -> Result<(), Box<dyn Error>> {
    let mut record = vec![0_u8; 8];
    put_u32(&mut record, 0, 8)?;
    put_u16(&mut record, 4, 4)?;
    let report = parse_usn_records(&record)?;

    assert!(!report.complete);
    assert_eq!(report.records.len(), 0);
    assert_eq!(report.unsupported.len(), 1);
    assert_eq!(
        report.unsupported.first().map(|item| item.major_version),
        Some(4)
    );
    Ok(())
}

#[test]
fn mft_independent_attributes_raw_provenance() -> Result<(), Box<dyn Error>> {
    let bytes = mft_record(111)?;
    let report = parse_mft(&bytes)?;
    let record = report.records.first().ok_or("MFT record missing")?;
    let name = record.file_names.first().ok_or("MFT name missing")?;

    assert_eq!(record.file_reference, 1_u64 << 48 | 1);
    assert_eq!(name.name, "alpha.bin");
    assert_eq!(record.source_range.offset, 0);
    assert!(record.timestamps_differ_from_file_name);
    assert_eq!(report.timestamp_differences, 1);
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("do not prove"))
    );
    Ok(())
}

#[test]
fn mft_reader_exact_later_ranges() -> Result<(), Box<dyn Error>> {
    let first = mft_record(100)?;
    let mut second = mft_record(101)?;
    put_u32(&mut second, 44, 2)?;
    let mut bytes = first;
    bytes.extend_from_slice(&second);

    let report = parse_mft_reader(Cursor::new(bytes.as_slice()))?;
    let second_record = report.records.get(1).ok_or("second MFT record missing")?;
    assert_eq!(report.source_sha256, format!("sha256:{}", sha256(&bytes)));
    assert_eq!(report.source_length, u64::try_from(bytes.len())?);
    assert_eq!(second_record.source_range.offset, 1024);
    assert_eq!(second_record.source_range.source, report.source_sha256);
    assert!(report.complete);

    let truncated_length = bytes.len().checked_sub(1).ok_or("empty MFT fixture")?;
    assert!(
        parse_mft_reader(Cursor::new(
            bytes.get(..truncated_length).ok_or("range missing")?
        ))
        .is_err()
    );
    Ok(())
}

#[test]
fn mft_reader_retained_byte_budget() -> Result<(), Box<dyn Error>> {
    let source_records = 16 * 1024 + 1;
    let source = many_mft_records(source_records)?;
    let report = parse_mft_reader(Cursor::new(source.as_slice()))?;

    assert_eq!(report.records_seen, u64::try_from(source_records)?);
    assert_eq!(report.records.len(), source_records - 1);
    assert_eq!(report.omitted_records, 1);
    assert_eq!(report.source_length, u64::try_from(source.len())?);
    assert!(!report.complete);
    Ok(())
}

#[test]
fn mft_visitor_ranges_summary_counts() -> Result<(), Box<dyn Error>> {
    let first = mft_record(100)?;
    let mut second = mft_record(101)?;
    put_u32(&mut second, 44, 2)?;
    let mut bytes = first;
    bytes.extend_from_slice(&second);
    let mut reader = Cursor::new(bytes.as_slice());
    let mut streamed = Vec::new();

    let report = visit_mft_records(&mut reader, |record| {
        streamed.push(record.clone());
        Ok(())
    })?;
    assert_eq!(report.source_sha256, format!("sha256:{}", sha256(&bytes)));
    assert_eq!(report.records_seen, 2);
    assert_eq!(report.streamed_records, 2);
    assert_eq!(report.records.len(), 0);
    assert_eq!(streamed.len(), 2);
    assert_eq!(
        streamed.get(1).map(|record| record.source_range.offset),
        Some(1024)
    );
    assert_eq!(
        streamed
            .get(1)
            .map(|record| record.source_range.source.as_str()),
        Some(report.source_sha256.as_str())
    );
    assert!(report.complete);
    Ok(())
}

#[test]
fn mft_visitor_bounded_detail_limit() -> Result<(), Box<dyn Error>> {
    let record_count = MAX_ENDPOINT_RECORDS
        .checked_add(1)
        .ok_or("MFT record count overflow")?;
    let source = many_mft_records(record_count)?;
    let expected_last = u32::try_from(record_count)?;
    let mut last_offset = None;
    let mut last_reference = None;
    let mut reader = Cursor::new(source.as_slice());
    let report = visit_mft_records(&mut reader, |record| {
        if record.record_number == expected_last {
            last_offset = Some(record.source_range.offset);
            last_reference = Some(record.source_range.source.clone());
        }
        Ok(())
    })?;
    let expected_offset = MAX_ENDPOINT_RECORDS
        .checked_mul(1024)
        .ok_or("MFT source offset overflow")?;

    assert_eq!(report.records_seen, u64::try_from(record_count)?);
    assert_eq!(report.streamed_records, u64::try_from(record_count)?);
    assert_eq!(report.omitted_records, 0);
    assert_eq!(report.reference_checks_omitted, 1);
    assert_eq!(last_offset, Some(u64::try_from(expected_offset)?));
    assert_eq!(
        last_reference.as_deref(),
        Some(report.source_sha256.as_str())
    );
    assert!(!report.complete);
    Ok(())
}

#[test]
fn mft_visitor_references_source_changes() -> Result<(), Box<dyn Error>> {
    let valid = mft_record(100)?;
    assert!(visit_truncated_mft(&valid).is_err());
    assert!(visit_duplicate_mft(&valid).is_err());
    assert!(visit_changed_mft(valid).is_err());
    Ok(())
}

#[test]
fn mft_bad_fixups_truncated_slots() -> Result<(), Box<dyn Error>> {
    let mut invalid_fixup = mft_record(100)?;
    put_u16(&mut invalid_fixup, 510, 0x9999)?;
    assert!(parse_mft(&invalid_fixup).is_err());

    let mut truncated = mft_record(100)?;
    truncated.pop();
    assert!(parse_mft(&truncated).is_err());

    let mut overlap = mft_record(100)?;
    put_u16(&mut overlap, 20, 52)?;
    assert!(parse_mft(&overlap).is_err());
    Ok(())
}

#[test]
fn mft_noncreation_timestamp_disagreements() -> Result<(), Box<dyn Error>> {
    let mut bytes = mft_record(100)?;
    put_u64(&mut bytes, 88, 201)?;
    let report = parse_mft(&bytes)?;
    let record = report.records.first().ok_or("MFT record missing")?;

    assert!(record.timestamps_differ_from_file_name);
    assert_eq!(report.timestamp_differences, 1);
    Ok(())
}

#[test]
fn exported_event_change_exact_range() -> Result<(), Box<dyn Error>> {
    let xml = sysmon_event_xml();
    let report = parse_event_xml(xml.as_bytes())?;
    let event = report.events.first().ok_or("event missing")?;
    let change = event
        .sysmon_time_change
        .as_ref()
        .ok_or("Sysmon Event 2 fields missing")?;
    let offset = usize::try_from(event.source_range.offset)?;
    let length = usize::try_from(event.source_range.length)?;

    assert_eq!(event.provider.as_deref(), Some("Microsoft-Windows-Sysmon"));
    assert_eq!(event.event_id.as_deref(), Some("2"));
    assert_eq!(change.target_filename, "C:\\Temp\\alpha.bin");
    assert_eq!(
        change.previous_creation_time,
        "2025-01-01T00:00:00.0000000Z"
    );
    assert_eq!(change.creation_time, "2025-01-02T00:00:00.0000000Z");
    let exact_event = xml
        .as_bytes()
        .get(offset..offset + length)
        .ok_or("event XML range is invalid")?;
    assert!(exact_event.starts_with(b"<Event "));
    assert!(exact_event.ends_with(b"</Event>"));
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("authenticity"))
    );
    Ok(())
}

#[test]
fn exported_event_duplicate_named_data() {
    let truncated = "<Events><Event><System><EventID>2</EventID></System>";
    assert!(parse_event_xml(truncated.as_bytes()).is_err());

    let duplicate = sysmon_event_xml().replace(
        "</EventData>",
        "<Data Name=\"Image\">second.exe</Data></EventData>",
    );
    assert!(parse_event_xml(duplicate.as_bytes()).is_err());
}

#[test]
fn evtx_envelope_crc_binxml_unparsed() -> Result<(), Box<dyn Error>> {
    let bytes = evtx_file()?;
    let report = parse_evtx_envelope(&bytes)?;
    let record = report.records.first().ok_or("record envelope missing")?;

    assert_eq!(report.chunks.len(), 1);
    assert_eq!(record.record_id, 7);
    assert_eq!(record.filetime_ticks, 13);
    assert_eq!(record.source_range.offset, 4096 + 512);
    assert_eq!(report.binxml_status, EvtxBinXmlStatus::NotParsed);
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("BinXML"))
    );

    let mut corrupt = bytes;
    let byte = corrupt
        .get_mut(4096 + 512 + 24)
        .ok_or("record byte missing")?;
    *byte ^= 1;
    assert!(parse_evtx_envelope(&corrupt).is_err());
    Ok(())
}

#[test]
fn evtx_envelope_file_header_crc() -> Result<(), Box<dyn Error>> {
    let mut truncated = evtx_file()?;
    truncated.pop();
    assert!(parse_evtx_envelope(&truncated).is_err());

    let mut corrupt_header = evtx_file()?;
    let byte = corrupt_header.get_mut(16).ok_or("header byte missing")?;
    *byte ^= 1;
    assert!(parse_evtx_envelope(&corrupt_header).is_err());
    Ok(())
}

#[test]
fn strace_import_code_identity_unclaimed() -> Result<(), Box<dyn Error>> {
    let line = b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x48\\x45\\x4c\\x4c\\x4f\", 5) = 5\n > /usr/lib/libc.so.6(send+0xa5) [0x12345]\n > /opt/app(+0x0) [0x45678]\n";
    let report = parse_strace(line)?;
    let event = report.events.first().ok_or("I/O observation missing")?;
    let socket = event.socket.as_ref().ok_or("socket tuple missing")?;

    assert_eq!(event.pid, Some(412));
    assert_eq!(event.direction, IoDirection::OutOfProcess);
    assert_eq!(event.bytes, b"HELLO");
    assert_eq!(
        socket.peer.address,
        "198.51.100.20".parse::<std::net::IpAddr>()?
    );
    assert_eq!(socket.peer.port, 443);
    assert!(
        event
            .source_range
            .length
            .checked_add(event.source_range.offset)
            .is_some()
    );
    assert!(
        report
            .limitations
            .iter()
            .any(|text| text.contains("function identity"))
    );
    let frame = event.frames.first().ok_or("observed stack frame missing")?;
    assert_eq!(frame.module.as_deref(), Some("/usr/lib/libc.so.6"));
    assert_eq!(frame.symbol.as_deref(), Some("send"));
    assert_eq!(frame.symbol_offset, Some(0xa5));
    assert_eq!(frame.instruction_pointer, Some(0x12345));
    assert_eq!(frame.source_range.source, report.source_sha256);
    Ok(())
}

#[test]
fn strace_import_unusable_exact_correlation() -> Result<(), Box<dyn Error>> {
    let line = b"412 write(4, \"\\x41\\x42\"..., 8) = 8\n";
    let report = parse_strace(line)?;
    let event = report.events.first().ok_or("I/O observation missing")?;

    assert!(!event.bytes_complete);
    assert_eq!(event.bytes, b"AB");
    assert_eq!(event.direction, IoDirection::OutOfProcess);
    Ok(())
}

#[test]
fn strace_correlate_io_captured_packets() -> Result<(), Box<dyn Error>> {
    // The parent only launches the test after a private scope has been proved
    #[cfg(target_os = "linux")]
    if !isolation::run_in_private_namespace()? {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let capture_path = directory.path().join("owned-loopback.pcapng");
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
            "/usr/bin/python3",
            "-c",
            LOOPBACK_SCRIPT,
        ])
        .arg(port.to_string())
        .output()?;
    assert!(output.status.success());
    let (mut connection, _) = listener.accept()?;
    let mut received = Vec::new();
    connection.read_to_end(&mut received)?;
    assert_eq!(received, LOOPBACK_BYTES);
    let report = parse_strace(&output.stderr)?;
    let event = report
        .events
        .iter()
        .find(|item| item.bytes == LOOPBACK_BYTES)
        .ok_or("controlled write event missing")?;
    assert!(event.bytes_complete);
    assert_eq!(event.direction, IoDirection::OutOfProcess);
    assert_ne!(event.frames.len(), 0);

    let capture_status = capture.0.wait()?;
    assert!(capture_status.success());
    let capture_bytes = std::fs::read(capture_path)?;
    let (case, reconstruction) = index_pcapng_packets(&capture_bytes)?;
    let scope = capture_source_id(&case)?;
    let correlation = correlate_trace_with_capture(&report, &reconstruction, &case, Some(scope))
        .into_iter()
        .find(|item| item.trace_source_range == event.source_range)
        .ok_or("trace correlation missing")?;
    assert_eq!(correlation.status, TraceMatchStatus::ExactUniqueMatch);
    assert_eq!(correlation.candidate_count, 1);
    assert_ne!(correlation.captured_ranges.len(), 0);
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

fn start_loopback_capture(path: &Path, port: u16) -> Result<CaptureProcess, Box<dyn Error>> {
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
    let stderr = capture.0.stderr.as_mut().ok_or("tcpdump stderr missing")?;
    let mut reader = BufReader::new(stderr);
    let mut ready = String::new();
    reader.read_line(&mut ready)?;
    drop(reader);
    if !ready.contains("Capturing on") || !ready.contains("lo") {
        return Err(format!("dumpcap did not start capture: {ready}").into());
    }
    Ok(capture)
}

fn index_pcapng_packets(bytes: &[u8]) -> Result<(Case, ReconstructionReport), Box<dyn Error>> {
    let mut reader = CaptureSource::new(Cursor::new(bytes))?;
    let mut case = Case::new();
    let source = case.add_source(
        "owned-loopback.pcapng",
        "capture",
        u64::try_from(bytes.len())?,
        &sha256(bytes),
        None,
    )?;
    let mut reconstructor = Reconstructor::new();
    let mut packet = 0_u32;
    while let Some(frame) = reader.next_packet()? {
        packet = packet.checked_add(1).ok_or("packet number overflow")?;
        reconstructor.observe(packet, &frame)?;
        let Some(CaptureLocator::PcapNg { data_offset, .. }) = frame.metadata().locator() else {
            return Err("PCAPNG packet source range missing".into());
        };
        case.add_bytes_node(
            "packet",
            frame.bytes(),
            vec![SourceRange {
                source: source.clone(),
                packet: Some(u64::from(packet)),
                offset: data_offset,
                length: u64::try_from(frame.bytes().len())?,
            }],
            json!({"record": packet, "captured_length": frame.bytes().len()}),
        )?;
    }
    if packet == 0 {
        return Err("loopback capture contains no packet records".into());
    }
    Ok((
        case,
        reconstructor.finish_for_source(&source, u64::from(packet))?,
    ))
}

#[test]
fn trace_exact_directional_bytes() -> Result<(), Box<dyn Error>> {
    let (case, reconstruction) = synthetic_capture(false)?;
    let trace = tcp_hello_trace()?;
    let correlations = correlate_trace_with_capture(
        &trace,
        &reconstruction,
        &case,
        Some(capture_source_id(&case)?),
    );
    let exact = correlations.first().ok_or("correlation missing")?;

    assert_eq!(exact.status, TraceMatchStatus::ExactUniqueMatch);
    assert_eq!(exact.candidate_count, 1);
    assert_eq!(
        exact.captured_ranges.first().map(|range| range.packet),
        Some(4)
    );

    let wrong_bytes = parse_strace(
        b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x4e\\x4f\", 2) = 2\n",
    )?;
    let missing = correlate_trace_with_capture(
        &wrong_bytes,
        &reconstruction,
        &case,
        Some(capture_source_id(&case)?),
    );
    assert_eq!(
        missing.first().map(|result| result.status),
        Some(TraceMatchStatus::BytesNotObserved)
    );
    Ok(())
}

#[test]
fn trace_repeated_bytes_ambiguous() -> Result<(), Box<dyn Error>> {
    let mut frames = synthetic_tcp_frames(true)?;
    frames.push(tcp_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        40_000,
        443,
        111,
        0x18,
        b"HELLO",
    )?);
    let (case, source) = case_for_frames("repeated.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let trace = tcp_hello_trace()?;
    let correlations = correlate_trace_with_capture(
        &trace,
        &reconstruction,
        &case,
        Some(capture_source_id(&case)?),
    );
    let result = correlations.first().ok_or("correlation missing")?;

    assert_eq!(result.status, TraceMatchStatus::Ambiguous);
    assert_eq!(result.candidate_count, 3);
    assert_eq!(result.captured_ranges.len(), 0);
    Ok(())
}

#[test]
fn trace_overlap_counts() -> Result<(), Box<dyn Error>> {
    let cases: &[(&[u8], &[u8], u64, TraceMatchStatus)] = &[
        (b"ABABABABABA", b"ABABA", 4, TraceMatchStatus::Ambiguous),
        (
            b"ABACABACABABACABAC",
            b"ABAC",
            4,
            TraceMatchStatus::Ambiguous,
        ),
        (b"UNIQUE", b"UNIQUE", 1, TraceMatchStatus::ExactUniqueMatch),
        (b"SHORT", b"LONGER", 0, TraceMatchStatus::BytesNotObserved),
    ];

    for &(payload, needle, expected_count, expected_status) in cases {
        let frame = udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, payload)?;
        let mut case = Case::new();
        let source = add_packet_source(&mut case, "overlap.pcap", 1, &frame)?;
        let mut reconstructor = Reconstructor::new();
        reconstructor.observe(1, &frame)?;
        let reconstruction = reconstructor.finish_for_source(&source, 1)?;
        let trace = trace_sendto("192.0.2.10:40000->198.51.100.20:53", needle)?;
        let correlations =
            correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
        let result = correlations.first().ok_or("correlation missing")?;

        assert_eq!(
            result.candidate_count, expected_count,
            "payload {payload:?}"
        );
        assert_eq!(result.status, expected_status, "payload {payload:?}");
    }
    Ok(())
}

#[test]
fn trace_byte_matches() -> Result<(), Box<dyn Error>> {
    let frame = udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, b"AZA")?;
    let frames = [frame];
    let (case, source) = case_for_frames("byte-match.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;

    let unique = trace_sendto("192.0.2.10:40000->198.51.100.20:53", b"Z")?;
    let result = correlate_trace_with_capture(&unique, &reconstruction, &case, Some(&source));
    let result = result.first().ok_or("unique byte result missing")?;
    assert_eq!(result.status, TraceMatchStatus::ExactUniqueMatch);
    assert_eq!(result.candidate_count, 1);
    assert_eq!(
        result.captured_ranges.first().map(|range| range.offset),
        Some(43)
    );

    let repeated = trace_sendto("192.0.2.10:40000->198.51.100.20:53", b"A")?;
    let result = correlate_trace_with_capture(&repeated, &reconstruction, &case, Some(&source));
    let result = result.first().ok_or("repeated byte result missing")?;
    assert_eq!(result.status, TraceMatchStatus::Ambiguous);
    assert_eq!(result.candidate_count, 2);
    assert_eq!(result.captured_ranges, Vec::new());

    let absent = trace_sendto("192.0.2.10:40000->198.51.100.20:53", b"Q")?;
    let result = correlate_trace_with_capture(&absent, &reconstruction, &case, Some(&source));
    let result = result.first().ok_or("absent byte result missing")?;
    assert_eq!(result.status, TraceMatchStatus::BytesNotObserved);
    assert_eq!(result.candidate_count, 0);

    let frames = [
        udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, b"Z")?,
        udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, b"Z")?,
    ];
    let (case, source) = case_for_frames("byte-messages.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let result = correlate_trace_with_capture(&unique, &reconstruction, &case, Some(&source));
    let result = result.first().ok_or("cross-message result missing")?;
    assert_eq!(result.status, TraceMatchStatus::Ambiguous);
    assert_eq!(result.candidate_count, 2);
    Ok(())
}

#[test]
fn trace_tcp_matches() -> Result<(), Box<dyn Error>> {
    let mut frames = synthetic_tcp_frames(false)?;
    frames.push(tcp_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        40_000,
        443,
        106,
        0x18,
        b"AAAAA",
    )?);
    let (case, source) = case_for_frames("tcp-match.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let cases: &[(&[u8], u64, TraceMatchStatus)] = &[
        (b"AAA", 3, TraceMatchStatus::Ambiguous),
        (b"AA", 4, TraceMatchStatus::Ambiguous),
        (b"A", 5, TraceMatchStatus::Ambiguous),
        (b"AAAAA", 1, TraceMatchStatus::ExactUniqueMatch),
        (b"Z", 0, TraceMatchStatus::BytesNotObserved),
        (b"AAAAAA", 0, TraceMatchStatus::BytesNotObserved),
    ];

    for &(needle, count, status) in cases {
        let trace = parse_strace(&strace_tcp_bytes(IoDirection::OutOfProcess, 443, needle))?;
        let result = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
        let result = result.first().ok_or("TCP match result missing")?;
        assert_eq!(result.candidate_count, count, "needle {needle:?}");
        assert_eq!(result.status, status, "needle {needle:?}");
        if status == TraceMatchStatus::ExactUniqueMatch {
            assert_eq!(
                result.captured_ranges.first().map(|range| range.packet),
                Some(5)
            );
        }
    }
    Ok(())
}

#[test]
fn trace_tcp_gaps() -> Result<(), Box<dyn Error>> {
    let mut frames = synthetic_tcp_frames(false)?;
    frames.pop().ok_or("TCP payload missing")?;
    frames.push(tcp_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        40_000,
        443,
        101,
        0x18,
        b"AB",
    )?);
    frames.push(tcp_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        40_000,
        443,
        105,
        0x18,
        b"CD",
    )?);
    let (case, source) = case_for_frames("tcp-gap.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let trace = parse_strace(&strace_tcp_bytes(IoDirection::OutOfProcess, 443, b"BC"))?;
    let correlations = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    let result = correlations.first().ok_or("gap result missing")?;

    assert_eq!(result.candidate_count, 0);
    assert_eq!(result.status, TraceMatchStatus::CaptureIncomplete);
    Ok(())
}

#[test]
fn trace_tcp_overflow() -> Result<(), Box<dyn Error>> {
    let (case, mut reconstruction) = synthetic_capture(false)?;
    let stream = reconstruction
        .sessions
        .first_mut()
        .and_then(|session| session.directions.first_mut())
        .ok_or("TCP stream missing")?;
    let span = stream
        .coverage
        .as_mut()
        .and_then(|coverage| coverage.spans.iter_mut().find(|span| span.bytes.is_some()))
        .ok_or("observed TCP span missing")?;
    span.offset = usize::MAX - 1;
    let cases: &[(&[u8], u64, TraceMatchStatus)] = &[
        (b"H", 1, TraceMatchStatus::CaptureProvenanceUnavailable),
        (b"E", 0, TraceMatchStatus::Ambiguous),
        (b"Z", 0, TraceMatchStatus::BytesNotObserved),
    ];

    for &(needle, count, status) in cases {
        let trace = parse_strace(&strace_tcp_bytes(IoDirection::OutOfProcess, 443, needle))?;
        let results = correlate_trace_with_capture(
            &trace,
            &reconstruction,
            &case,
            Some(capture_source_id(&case)?),
        );
        let result = results.first().ok_or("overflow result missing")?;
        assert_eq!(result.candidate_count, count, "needle {needle:?}");
        assert_eq!(result.status, status, "needle {needle:?}");
    }

    reconstruction
        .sessions
        .first_mut()
        .and_then(|session| session.directions.first_mut())
        .and_then(|stream| stream.coverage.as_mut())
        .and_then(|coverage| coverage.spans.iter_mut().find(|span| span.bytes.is_some()))
        .ok_or("observed TCP span missing")?
        .offset = usize::MAX - 3;
    for &(needle, count) in &[(b"LL".as_slice(), 0), (b"L".as_slice(), 1)] {
        let trace = parse_strace(&strace_tcp_bytes(IoDirection::OutOfProcess, 443, needle))?;
        let results = correlate_trace_with_capture(
            &trace,
            &reconstruction,
            &case,
            Some(capture_source_id(&case)?),
        );
        let result = results.first().ok_or("boundary result missing")?;
        assert_eq!(result.candidate_count, count, "needle {needle:?}");
        assert_eq!(
            result.status,
            TraceMatchStatus::Ambiguous,
            "needle {needle:?}"
        );
    }
    Ok(())
}

#[test]
fn trace_duplicate_ranges() -> Result<(), Box<dyn Error>> {
    let frame = udp_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        40_000,
        53,
        b"HELLOWORLD",
    )?;
    let mut case = Case::new();
    let source = add_packet_source(&mut case, "duplicates.pcap", 1, &frame)?;
    let mut reconstructor = Reconstructor::new();
    reconstructor.observe(1, &frame)?;
    let reconstruction = reconstructor.finish_for_source(&source, 1)?;
    let first_line = strace_sendto_line("192.0.2.10:40000->198.51.100.20:53", b"HELLO");
    let second_line = strace_sendto_line("192.0.2.10:40000->198.51.100.20:53", b"WORLD");
    let changed = strace_sendto_line("192.0.2.10:40000->198.51.100.20:54", b"HELLO");
    let mut trace_bytes = first_line.clone();
    trace_bytes.extend_from_slice(&second_line);
    trace_bytes.extend_from_slice(&changed);
    trace_bytes.extend_from_slice(&first_line);
    trace_bytes.extend_from_slice(&second_line);
    let trace = parse_strace(&trace_bytes)?;
    let correlations = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    let first = correlations.first().ok_or("first correlation missing")?;
    let second = correlations.get(1).ok_or("second correlation missing")?;
    let changed = correlations.get(2).ok_or("changed correlation missing")?;
    let fourth = correlations.get(3).ok_or("fourth correlation missing")?;
    let fifth = correlations.get(4).ok_or("fifth correlation missing")?;
    let first_event = trace.events.first().ok_or("first trace event missing")?;
    let second_event = trace.events.get(1).ok_or("second trace event missing")?;
    let fourth_event = trace.events.get(3).ok_or("fourth trace event missing")?;
    let fifth_event = trace.events.get(4).ok_or("fifth trace event missing")?;

    assert_eq!(first.status, TraceMatchStatus::ExactUniqueMatch);
    assert_eq!(first.candidate_count, 1);
    assert_eq!(
        first.captured_ranges.first().map(|range| range.packet),
        Some(1)
    );
    assert_eq!(first.trace_source_range, first_event.source_range);
    assert_eq!(second.status, TraceMatchStatus::ExactUniqueMatch);
    assert_eq!(second.candidate_count, 1);
    assert_eq!(second.trace_source_range, second_event.source_range);
    assert_ne!(first.captured_ranges, second.captured_ranges);
    assert_eq!(changed.status, TraceMatchStatus::NoMatchingFlow);
    assert_eq!(changed.candidate_count, 0);
    assert_eq!(fourth.trace_source_range, fourth_event.source_range);
    let mut expected_fourth = first.clone();
    expected_fourth.trace_source_range = fourth.trace_source_range.clone();
    assert_eq!(&expected_fourth, fourth);
    assert_eq!(fifth.trace_source_range, fifth_event.source_range);
    let mut expected_fifth = second.clone();
    expected_fifth.trace_source_range = fifth.trace_source_range.clone();
    assert_eq!(&expected_fifth, fifth);
    Ok(())
}

#[test]
fn trace_split_ranges() -> Result<(), Box<dyn Error>> {
    let frames = split_range_frames()?;
    let (case, source) = case_for_frames("split-ranges.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let trace = parse_strace(&strace_tcp_bytes(IoDirection::OutOfProcess, 443, b"ABCD"))?;
    let correlations = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    let result = correlations.first().ok_or("correlation missing")?;
    let fourth_offset = frames
        .iter()
        .take(3)
        .map(|frame| frame.bytes().len())
        .sum::<usize>()
        .checked_add(54)
        .ok_or("fourth packet offset overflow")?;
    let fifth_offset = frames
        .iter()
        .take(4)
        .map(|frame| frame.bytes().len())
        .sum::<usize>()
        .checked_add(54)
        .ok_or("fifth packet offset overflow")?;
    let ranges = result
        .captured_ranges
        .iter()
        .map(|range| {
            (
                range.source.as_str(),
                range.packet,
                range.offset,
                range.length,
            )
        })
        .collect::<Vec<_>>();

    assert_eq!(result.status, TraceMatchStatus::ExactUniqueMatch);
    assert_eq!(result.candidate_count, 1);
    assert_eq!(
        ranges,
        vec![
            (source.as_str(), 4, u64::try_from(fourth_offset)?, 2),
            (source.as_str(), 5, u64::try_from(fifth_offset)?, 2),
        ]
    );
    Ok(())
}

#[test]
fn trace_unusable() -> Result<(), Box<dyn Error>> {
    let frame = udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40_000, 53, b"HELLO")?;
    let frames = [frame];
    let (case, source) = case_for_frames("unusable.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let mut trace = trace_sendto("192.0.2.10:40000->198.51.100.20:53", b"HELLO")?;
    let valid = trace.events.first().ok_or("trace event missing")?.clone();
    let mut incomplete = valid.clone();
    incomplete.bytes_complete = false;
    let mut empty = valid.clone();
    empty.bytes.clear();
    let mut socketless = valid.clone();
    socketless.socket = None;
    let mut repeated = valid.clone();
    for (index, event) in [&mut incomplete, &mut empty, &mut socketless, &mut repeated]
        .into_iter()
        .enumerate()
    {
        event.source_range.offset = u64::try_from(index + 1)?.saturating_mul(100);
    }
    trace.events = vec![valid, incomplete, empty, socketless, repeated];
    let correlations = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    let statuses = correlations
        .iter()
        .map(|correlation| correlation.status)
        .collect::<Vec<_>>();

    assert_eq!(
        statuses,
        vec![
            TraceMatchStatus::ExactUniqueMatch,
            TraceMatchStatus::IncompleteTraceBytes,
            TraceMatchStatus::NoTransferredBytes,
            TraceMatchStatus::FlowUnavailable,
            TraceMatchStatus::ExactUniqueMatch,
        ]
    );
    for (event, correlation) in trace.events.iter().zip(&correlations) {
        assert_eq!(correlation.trace_source_range, event.source_range);
    }
    for correlation in correlations.iter().skip(1).take(3) {
        assert_eq!(correlation.candidate_count, 0);
        assert_eq!(correlation.captured_ranges.as_slice(), &[]);
    }
    let first = correlations.first().ok_or("first result missing")?;
    let repeated = correlations.last().ok_or("repeated result missing")?;
    let mut expected = first.clone();
    expected.trace_source_range = repeated.trace_source_range.clone();
    assert_eq!(&expected, repeated);
    Ok(())
}

#[test]
fn trace_index_boundary() -> Result<(), Box<dyn Error>> {
    let mut frames = (0_u16..31)
        .map(|offset| {
            udp_frame(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                40_000 + offset,
                53,
                b"MATCH",
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    frames.push(udp6_frame(IPV6_CLIENT, IPV6_SERVER, 40_000, 53, b"MATCH")?);
    frames.push(udp_frame(
        [192, 0, 2, 10],
        [198, 51, 100, 20],
        40_000,
        53,
        b"MATCH",
    )?);
    let (case, source) = case_for_frames("indexed.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let mut trace_bytes = (0_u16..31).fold(Vec::new(), |mut bytes, offset| {
        bytes.extend_from_slice(&strace_sendto_line(
            &format!("192.0.2.10:{}->198.51.100.20:53", 40_000 + offset),
            b"MATCH",
        ));
        bytes
    });
    trace_bytes.extend_from_slice(&strace_sendto_line(
        "[2001:db8::1]:40000->[2001:db8::2]:53",
        b"MATCH",
    ));
    let trace = parse_strace(&trace_bytes)?;
    let mut below_threshold = trace.clone();
    below_threshold.events.pop().ok_or("trace event missing")?;
    let unindexed =
        correlate_trace_with_capture(&below_threshold, &reconstruction, &case, Some(&source));
    let correlations = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));

    assert_eq!(
        unindexed.as_slice(),
        correlations.get(..31).ok_or("indexed results missing")?
    );
    assert_eq!(correlations.len(), 32);
    for (index, correlation) in correlations.iter().enumerate() {
        if index == 0 {
            assert_eq!(correlation.status, TraceMatchStatus::Ambiguous);
            assert_eq!(correlation.candidate_count, 2);
            assert_eq!(correlation.captured_ranges, Vec::new());
            continue;
        }
        assert_eq!(correlation.status, TraceMatchStatus::ExactUniqueMatch);
        assert_eq!(correlation.candidate_count, 1);
        let range = correlation
            .captured_ranges
            .first()
            .ok_or("indexed packet range missing")?;
        let (packet, offset) = if index == 31 {
            (32, 31 * 47 + 62)
        } else {
            (index + 1, index * 47 + 42)
        };
        assert_eq!(range.packet, u64::try_from(packet)?);
        assert_eq!(range.source, source);
        assert_eq!(range.offset, u64::try_from(offset)?);
        assert_eq!(range.length, 5);
        assert_eq!(
            correlation.trace_source_range,
            trace
                .events
                .get(index)
                .ok_or("indexed trace event missing")?
                .source_range
        );
    }
    Ok(())
}

#[test]
fn trace_tcp_index() -> Result<(), Box<dyn Error>> {
    let frames = indexed_tcp_frames()?;
    let (case, source) = case_for_frames("indexed-tcp.pcap", &frames, 1)?;
    let mut reconstruction = reconstruct(&frames, &source)?;
    let trace_bytes = indexed_tcp_trace()?;
    let trace = parse_strace(&trace_bytes)?;
    let correlations = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));

    assert_eq!(correlations.len(), 33);
    for (index, correlation) in correlations
        .get(..32)
        .ok_or("TCP correlations missing")?
        .iter()
        .enumerate()
    {
        assert_eq!(correlation.status, TraceMatchStatus::ExactUniqueMatch);
        assert_eq!(correlation.candidate_count, 1);
        let packet = index / 2 * 5 + if index % 2 == 0 { 4 } else { 5 };
        assert_eq!(
            correlation
                .captured_ranges
                .first()
                .map(|range| range.packet),
            Some(u64::try_from(packet)?)
        );
    }
    let missing = correlations.get(32).ok_or("missing-flow result missing")?;
    assert_eq!(missing.status, TraceMatchStatus::NoMatchingFlow);
    assert_eq!(missing.candidate_count, 0);

    assert_eq!(reconstruction.sessions.len(), 16);
    for session in &mut reconstruction.sessions {
        session.handshake.status = HandshakeStatus::Ambiguous;
    }
    let ambiguous = correlate_trace_with_capture(&trace, &reconstruction, &case, Some(&source));
    assert!(
        ambiguous
            .get(..32)
            .ok_or("ambiguous correlations missing")?
            .iter()
            .all(|correlation| {
                correlation.status == TraceMatchStatus::Ambiguous
                    && correlation.candidate_count == 1
                    && correlation.captured_ranges.is_empty()
            })
    );
    assert_eq!(
        ambiguous
            .get(32)
            .ok_or("ambiguous missing-flow result missing")?
            .status,
        TraceMatchStatus::CaptureIncomplete
    );
    Ok(())
}

#[test]
fn trace_ambiguous_generation() -> Result<(), Box<dyn Error>> {
    let (case, mut reconstruction) = synthetic_capture(false)?;
    reconstruction
        .sessions
        .first_mut()
        .ok_or("TCP session missing")?
        .generation_ambiguous = true;
    let correlations = correlate_trace_with_capture(
        &tcp_hello_trace()?,
        &reconstruction,
        &case,
        Some(capture_source_id(&case)?),
    );
    let result = correlations.first().ok_or("correlation missing")?;

    assert_eq!(result.status, TraceMatchStatus::Ambiguous);
    assert_eq!(result.candidate_count, 1);
    assert_eq!(result.captured_ranges.len(), 0);
    Ok(())
}

#[test]
fn trace_ambiguous_handshake() -> Result<(), Box<dyn Error>> {
    let frames = [
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40_000,
            443,
            100,
            0x02,
            b"",
        )?,
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40_000,
            443,
            100,
            0x02,
            b"HELLO",
        )?,
        tcp_frame_with_ack(500, 101)?,
        tcp_frame_with_ack(500, 106)?,
    ];
    let (case, source) = case_for_frames("ambiguous-handshake.pcap", &frames, 1)?;
    let reconstruction = reconstruct(&frames, &source)?;
    let session = reconstruction.sessions.first().ok_or("missing session")?;
    assert_eq!(session.handshake.status, HandshakeStatus::Ambiguous);
    assert!(!session.generation_ambiguous);
    assert!(
        session
            .directions
            .iter()
            .all(|stream| !stream.sequence_ambiguous)
    );

    let results =
        correlate_trace_with_capture(&tcp_hello_trace()?, &reconstruction, &case, Some(&source));
    let result = results.first().ok_or("correlation missing")?;
    assert_eq!(result.status, TraceMatchStatus::Ambiguous);
    assert_eq!(result.candidate_count, 1);
    assert_eq!(result.captured_ranges, Vec::new());
    Ok(())
}

#[test]
fn trace_missing_provenance() -> Result<(), Box<dyn Error>> {
    let frames = synthetic_tcp_frames(false)?;
    let source_bytes = frames
        .iter()
        .flat_map(|frame| frame.bytes().iter().copied())
        .collect::<Vec<_>>();
    let mut case = Case::new();
    let source = case.add_source(
        "missing-provenance.pcap",
        "capture",
        u64::try_from(source_bytes.len())?,
        &sha256(&source_bytes),
        None,
    )?;
    let reconstruction = reconstruct(&frames, &source)?;
    let correlations =
        correlate_trace_with_capture(&tcp_hello_trace()?, &reconstruction, &case, Some(&source));
    let result = correlations.first().ok_or("correlation missing")?;

    assert_eq!(
        result.status,
        TraceMatchStatus::CaptureProvenanceUnavailable
    );
    assert_eq!(result.candidate_count, 1);
    assert_eq!(result.captured_ranges.len(), 0);
    Ok(())
}

#[test]
fn trace_match_capture_incomplete() -> Result<(), Box<dyn Error>> {
    let (case, mut reconstruction) = synthetic_capture(false)?;
    reconstruction.complete = false;
    let trace = tcp_hello_trace()?;
    let correlations = correlate_trace_with_capture(
        &trace,
        &reconstruction,
        &case,
        Some(capture_source_id(&case)?),
    );
    let result = correlations.first().ok_or("correlation missing")?;

    assert_eq!(result.status, TraceMatchStatus::CaptureIncomplete);
    assert_eq!(
        result.captured_ranges.first().map(|range| range.packet),
        Some(4)
    );
    Ok(())
}

#[test]
fn bound_source_without_scope() -> Result<(), Box<dyn Error>> {
    let (case, reconstruction, _, _) = two_source_udp_case(b"HELLO")?;
    let trace = trace_sendto("192.0.2.10:40000->198.51.100.20:53", b"HELLO")?;
    let unresolved = correlate_trace_with_capture(&trace, &reconstruction, &case, None);
    assert_eq!(
        unresolved.first().map(|result| result.status),
        Some(TraceMatchStatus::ExactUniqueMatch)
    );
    Ok(())
}

#[test]
fn source_local_packet_numbers() -> Result<(), Box<dyn Error>> {
    let (case, reconstruction, first_source_scope, other_source_scope) =
        two_source_udp_case(b"HELLO")?;
    let trace_a = trace_sendto("192.0.2.10:40000->198.51.100.20:53", b"HELLO")?;
    let scoped =
        correlate_trace_with_capture(&trace_a, &reconstruction, &case, Some(&first_source_scope));
    let exact = scoped.first().ok_or("source-scoped correlation missing")?;
    assert_eq!(exact.status, TraceMatchStatus::ExactUniqueMatch);
    assert_eq!(exact.candidate_count, 1);
    assert_eq!(
        exact
            .captured_ranges
            .first()
            .map(|range| range.source.as_str()),
        Some(first_source_scope.as_str())
    );
    assert_eq!(
        exact.captured_ranges.first().map(|range| range.offset),
        Some(42)
    );

    let trace_b = trace_sendto("203.0.113.10:41000->203.0.113.20:53", b"WORLD")?;
    let other_flow =
        correlate_trace_with_capture(&trace_b, &reconstruction, &case, Some(&other_source_scope));
    assert_eq!(
        other_flow.first().map(|result| result.status),
        Some(TraceMatchStatus::CaptureProvenanceUnavailable)
    );
    assert_eq!(
        other_flow.first().map(|result| result.candidate_count),
        Some(0)
    );

    let wrong_source =
        correlate_trace_with_capture(&trace_a, &reconstruction, &case, Some(&other_source_scope));
    assert_eq!(
        wrong_source.first().map(|result| result.status),
        Some(TraceMatchStatus::CaptureProvenanceUnavailable)
    );
    assert_eq!(
        wrong_source.first().map(|result| result.candidate_count),
        Some(0)
    );

    let (case, reconstruction, _, other_source_scope) = two_source_udp_case(b"HELLOHELLO")?;
    let wrong_source =
        correlate_trace_with_capture(&trace_a, &reconstruction, &case, Some(&other_source_scope));
    assert_eq!(
        wrong_source.first().map(|result| result.status),
        Some(TraceMatchStatus::CaptureProvenanceUnavailable)
    );
    assert_eq!(
        wrong_source.first().map(|result| result.candidate_count),
        Some(0)
    );
    Ok(())
}

fn two_source_udp_case(
    payload: &[u8],
) -> Result<(Case, ReconstructionReport, String, String), Box<dyn Error>> {
    let mut case = Case::new();
    let frame_a = udp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40000, 53, payload)?;
    let frame_b = udp_frame([203, 0, 113, 10], [203, 0, 113, 20], 41000, 53, b"WORLD")?;
    let source_a = add_packet_source(&mut case, "source-a.pcap", 1, &frame_a)?;
    let source_b = add_packet_source(&mut case, "source-b.pcap", 1, &frame_b)?;
    let mut reconstructor = Reconstructor::new();
    reconstructor.observe(1, &frame_a)?;
    let reconstruction = reconstructor.finish_for_source(&source_a, 1)?;
    Ok((case, reconstruction, source_a, source_b))
}

fn trace_sendto(
    endpoints: &str,
    payload: &[u8],
) -> Result<l2_workbench::endpoint::TraceIoReport, Box<dyn Error>> {
    let line = strace_sendto_line(endpoints, payload);
    Ok(parse_strace(&line)?)
}

const TCP_HELLO_LINE: &[u8] = b"412 write(4<TCP:[192.0.2.10:40000->198.51.100.20:443]>, \"\\x48\\x45\\x4c\\x4c\\x4f\", 5) = 5\n";

fn strace_tcp_bytes(direction: IoDirection, peer_port: u16, payload: &[u8]) -> Vec<u8> {
    strace_tcp_flow(direction, 40_000, peer_port, payload)
}

fn strace_tcp_flow(
    direction: IoDirection,
    local_port: u16,
    peer_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let syscall = match direction {
        IoDirection::IntoProcess => "read",
        IoDirection::OutOfProcess => "write",
    };
    let mut line =
        format!("412 {syscall}(4<TCP:[192.0.2.10:{local_port}->198.51.100.20:{peer_port}]>, \"")
            .into_bytes();
    for byte in payload {
        line.extend_from_slice(format!("\\x{byte:02x}").as_bytes());
    }
    line.extend_from_slice(format!("\", {}) = {}\n", payload.len(), payload.len()).as_bytes());
    line
}

fn indexed_tcp_frames() -> Result<Vec<CapturedFrame>, Box<dyn Error>> {
    let mut frames = Vec::new();
    for flow in 0_u16..16 {
        let port = 40_000 + flow;
        let outgoing = 0x80 + u8::try_from(flow)?;
        let incoming = 0xa0 + u8::try_from(flow)?;
        frames.extend([
            tcp_frame(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                port,
                443,
                100,
                0x02,
                b"",
            )?,
            tcp_frame(
                [198, 51, 100, 20],
                [192, 0, 2, 10],
                443,
                port,
                500,
                0x12,
                b"",
            )?,
            tcp_frame(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                port,
                443,
                101,
                0x10,
                b"",
            )?,
            tcp_frame(
                [192, 0, 2, 10],
                [198, 51, 100, 20],
                port,
                443,
                101,
                0x18,
                &[outgoing],
            )?,
            tcp_frame(
                [198, 51, 100, 20],
                [192, 0, 2, 10],
                443,
                port,
                501,
                0x18,
                &[incoming],
            )?,
        ]);
    }
    Ok(frames)
}

fn indexed_tcp_trace() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut trace = Vec::new();
    for flow in 0_u16..16 {
        let port = 40_000 + flow;
        trace.extend_from_slice(&strace_tcp_flow(
            IoDirection::OutOfProcess,
            port,
            443,
            &[0x80 + u8::try_from(flow)?],
        ));
        trace.extend_from_slice(&strace_tcp_flow(
            IoDirection::IntoProcess,
            port,
            443,
            &[0xa0 + u8::try_from(flow)?],
        ));
    }
    trace.extend_from_slice(&strace_tcp_bytes(IoDirection::OutOfProcess, 444, &[0x80]));
    Ok(trace)
}

fn tcp_hello_trace() -> Result<l2_workbench::endpoint::TraceIoReport, Box<dyn Error>> {
    Ok(parse_strace(TCP_HELLO_LINE)?)
}

fn capture_source_id(case: &Case) -> Result<&str, Box<dyn Error>> {
    case.sources()
        .first()
        .map(|source| source.id.as_str())
        .ok_or_else(|| "capture source missing".into())
}

fn synthetic_capture(
    duplicate_application_bytes: bool,
) -> Result<(Case, ReconstructionReport), Box<dyn Error>> {
    let frames = synthetic_tcp_frames(duplicate_application_bytes)?;
    let (case, source) = case_for_frames("controlled.pcap", &frames, 1)?;
    Ok((case, reconstruct(&frames, &source)?))
}

fn reconstruct(
    frames: &[CapturedFrame],
    source: &str,
) -> Result<ReconstructionReport, Box<dyn Error>> {
    let mut reconstructor = Reconstructor::new();
    for (index, frame) in frames.iter().enumerate() {
        reconstructor.observe(u32::try_from(index + 1)?, frame)?;
    }
    Ok(reconstructor.finish_for_source(source, u64::try_from(frames.len())?)?)
}

fn case_for_frames(
    label: &str,
    frames: &[CapturedFrame],
    first_record: u32,
) -> Result<(Case, String), Box<dyn Error>> {
    let source_bytes = frames
        .iter()
        .flat_map(|frame| frame.bytes().iter().copied())
        .collect::<Vec<_>>();
    let mut case = Case::new();
    let source = case.add_source(
        label,
        "capture",
        u64::try_from(source_bytes.len())?,
        &sha256(&source_bytes),
        None,
    )?;
    let mut offset = 0_u64;
    for (index, frame) in frames.iter().enumerate() {
        let packet = first_record
            .checked_add(u32::try_from(index)?)
            .ok_or("packet number overflow")?;
        let length = u64::try_from(frame.bytes().len())?;
        case.add_bytes_node(
            "packet",
            frame.bytes(),
            vec![SourceRange {
                source: source.clone(),
                packet: Some(u64::from(packet)),
                offset,
                length,
            }],
            json!({"record": packet, "captured_length": frame.bytes().len()}),
        )?;
        offset = offset.checked_add(length).ok_or("source offset overflow")?;
    }
    Ok((case, source))
}

fn synthetic_tcp_frames(
    duplicate_application_bytes: bool,
) -> Result<Vec<CapturedFrame>, Box<dyn Error>> {
    let mut frames = vec![
        tcp_frame([192, 0, 2, 10], [198, 51, 100, 20], 40000, 443, 100, 2, b"")?,
        tcp_frame(
            [198, 51, 100, 20],
            [192, 0, 2, 10],
            443,
            40000,
            500,
            0x12,
            b"",
        )?,
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40000,
            443,
            101,
            0x10,
            b"",
        )?,
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40000,
            443,
            101,
            0x18,
            b"HELLO",
        )?,
    ];
    if duplicate_application_bytes {
        frames.push(tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40000,
            443,
            106,
            0x18,
            b"HELLO",
        )?);
    }
    Ok(frames)
}

fn split_range_frames() -> Result<Vec<CapturedFrame>, Box<dyn Error>> {
    Ok(vec![
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40_000,
            443,
            100,
            0x02,
            b"",
        )?,
        tcp_frame(
            [198, 51, 100, 20],
            [192, 0, 2, 10],
            443,
            40_000,
            500,
            0x12,
            b"",
        )?,
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40_000,
            443,
            101,
            0x10,
            b"",
        )?,
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40_000,
            443,
            101,
            0x18,
            b"AB",
        )?,
        tcp_frame(
            [192, 0, 2, 10],
            [198, 51, 100, 20],
            40_000,
            443,
            103,
            0x18,
            b"CD",
        )?,
    ])
}

fn tcp_frame(
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    flags: u8,
    payload: &[u8],
) -> Result<CapturedFrame, Box<dyn Error>> {
    let ip_length = u16::try_from(40 + payload.len())?;
    let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
    bytes.extend_from_slice(&[0x45, 0]);
    bytes.extend_from_slice(&ip_length.to_be_bytes());
    bytes.extend_from_slice(&42_u16.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(&[64, 6, 0, 0]);
    bytes.extend_from_slice(&source);
    bytes.extend_from_slice(&destination);
    bytes.extend_from_slice(&source_port.to_be_bytes());
    bytes.extend_from_slice(&destination_port.to_be_bytes());
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&0_u32.to_be_bytes());
    bytes.extend_from_slice(&[0x50, flags, 0x20, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(payload);
    let original_length = u32::try_from(bytes.len())?;
    Ok(CapturedFrame::new(
        bytes,
        CaptureMetadata::unknown(
            InterfaceId {
                section: 0,
                index: 0,
            },
            original_length,
        ),
    )?)
}

fn tcp_frame_with_ack(
    sequence: u32,
    acknowledgement: u32,
) -> Result<CapturedFrame, Box<dyn Error>> {
    let frame = tcp_frame(
        [198, 51, 100, 20],
        [192, 0, 2, 10],
        443,
        40_000,
        sequence,
        0x12,
        b"",
    )?;
    let mut bytes = frame.bytes().to_vec();
    bytes
        .get_mut(42..46)
        .ok_or("missing TCP acknowledgement")?
        .copy_from_slice(&acknowledgement.to_be_bytes());
    Ok(CapturedFrame::new(bytes, frame.metadata().clone())?)
}

fn udp_frame(
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Result<CapturedFrame, Box<dyn Error>> {
    let udp_length = u16::try_from(8 + payload.len())?;
    let ip_length = u16::try_from(20 + usize::from(udp_length))?;
    let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
    bytes.extend_from_slice(&[0x45, 0]);
    bytes.extend_from_slice(&ip_length.to_be_bytes());
    bytes.extend_from_slice(&42_u16.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(&[64, 17, 0, 0]);
    bytes.extend_from_slice(&source);
    bytes.extend_from_slice(&destination);
    bytes.extend_from_slice(&source_port.to_be_bytes());
    bytes.extend_from_slice(&destination_port.to_be_bytes());
    bytes.extend_from_slice(&udp_length.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(payload);
    let original_length = u32::try_from(bytes.len())?;
    Ok(CapturedFrame::new(
        bytes,
        CaptureMetadata::unknown(
            InterfaceId {
                section: 0,
                index: 0,
            },
            original_length,
        ),
    )?)
}

fn udp6_frame(
    source: [u8; 16],
    destination: [u8; 16],
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Result<CapturedFrame, Box<dyn Error>> {
    let udp_length = u16::try_from(8 + payload.len())?;
    let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xdd];
    bytes.extend_from_slice(&[0x60, 0, 0, 0]);
    bytes.extend_from_slice(&udp_length.to_be_bytes());
    bytes.extend_from_slice(&[17, 64]);
    bytes.extend_from_slice(&source);
    bytes.extend_from_slice(&destination);
    bytes.extend_from_slice(&source_port.to_be_bytes());
    bytes.extend_from_slice(&destination_port.to_be_bytes());
    bytes.extend_from_slice(&udp_length.to_be_bytes());
    bytes.extend_from_slice(&0_u16.to_be_bytes());
    bytes.extend_from_slice(payload);
    let original_length = u32::try_from(bytes.len())?;
    Ok(CapturedFrame::new(
        bytes,
        CaptureMetadata::unknown(
            InterfaceId {
                section: 0,
                index: 0,
            },
            original_length,
        ),
    )?)
}

const IPV6_CLIENT: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const IPV6_SERVER: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

fn add_packet_source(
    case: &mut Case,
    label: &str,
    packet: u32,
    frame: &CapturedFrame,
) -> Result<String, Box<dyn Error>> {
    let frame_length = u64::try_from(frame.bytes().len())?;
    let source = case.add_source(label, "capture", frame_length, &sha256(frame.bytes()), None)?;
    case.add_bytes_node(
        "packet",
        frame.bytes(),
        vec![SourceRange {
            source: source.clone(),
            packet: Some(u64::from(packet)),
            offset: 0,
            length: frame_length,
        }],
        json!({"record": packet, "captured_length": frame.bytes().len()}),
    )?;
    Ok(source)
}

fn visit_truncated_mft(source: &[u8]) -> Result<(), MftVisitError> {
    let mut truncated = source.to_vec();
    let length = truncated.len().saturating_sub(1);
    truncated.truncate(length);
    let mut reader = Cursor::new(truncated);
    visit_mft_records(&mut reader, |_| Ok(()))?;
    Ok(())
}

fn visit_duplicate_mft(record: &[u8]) -> Result<(), MftVisitError> {
    let mut duplicate = record.to_vec();
    duplicate.extend_from_slice(record);
    let mut reader = Cursor::new(duplicate);
    visit_mft_records(&mut reader, |_| Ok(()))?;
    Ok(())
}

fn visit_changed_mft(source: Vec<u8>) -> Result<(), MftVisitError> {
    let mut reader = RewritingReader {
        cursor: Cursor::new(source),
        rewinds: 0,
    };
    visit_mft_records(&mut reader, |_| Ok(()))?;
    Ok(())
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
    fn seek(&mut self, position: SeekFrom) -> std::io::Result<u64> {
        if position == SeekFrom::Start(0) {
            self.rewinds = self.rewinds.saturating_add(1);
            if self.rewinds == 2
                && let Some(record_number) = self.cursor.get_mut().get_mut(44..48)
            {
                record_number.copy_from_slice(&2_u32.to_le_bytes());
            }
        }
        self.cursor.seek(position)
    }
}

fn many_mft_records(count: usize) -> Result<Vec<u8>, FixtureError> {
    let capacity = count
        .checked_mul(1024)
        .ok_or(FixtureError("MFT source size overflow"))?;
    let mut source = Vec::with_capacity(capacity);
    for number in 1..=count {
        let mut record = mft_record(u64::try_from(number)?)?;
        put_u32(&mut record, 44, u32::try_from(number)?)?;
        source.extend_from_slice(&record);
    }
    Ok(source)
}
#[path = "endpoint/strace.rs"]
mod strace;
