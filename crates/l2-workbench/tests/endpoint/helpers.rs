use super::support::{
    ALT_CLIENT_IP, ALT_SERVER_IP, CLIENT_IP, FixtureError, SERVER_IP, TestResult, hex_escape,
    mft_record, put_u32, strace_sendto_line,
};
use l2_capture::{CaptureMetadata, CapturedFrame, InterfaceId};
use l2_pcap::{CaptureLocator, CaptureSource};
use l2_workbench::{
    endpoint::{
        IoDirection, TraceCorrelation, TraceIoReport, TraceMatchStatus as S,
        correlate_trace_with_capture, parse_strace,
    },
    evidence::{Case, SourceRange},
    reconstruction::{ReconstructionReport, Reconstructor},
    sha256,
};
use serde_json::json;
use std::{
    io::{BufRead, BufReader, Cursor, Read, Seek, SeekFrom},
    path::Path,
    process::{Child, Command, Stdio},
};

pub(super) const LOOPBACK_BYTES: &[u8] = b"owned-loopback-fixture";
pub(super) const LOOPBACK_SCRIPT: &str = "import socket,sys; client=socket.create_connection(('127.0.0.1', int(sys.argv[1]))); client.sendall(b'owned-loopback-fixture'); client.close()";

pub(super) struct CaptureProcess(pub(super) Child);

impl Drop for CaptureProcess {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub(super) fn start_loopback_capture(path: &Path, port: u16) -> TestResult<CaptureProcess> {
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

pub(super) fn index_pcapng_packets(bytes: &[u8]) -> TestResult<(Case, ReconstructionReport)> {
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

pub(super) fn check_tcp(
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

pub(super) fn check_udp(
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

pub(super) fn assert_same_except_trace_range(
    expected: &TraceCorrelation,
    actual: &TraceCorrelation,
) {
    let mut normalized = expected.clone();
    normalized.trace_source_range = actual.trace_source_range.clone();
    assert_eq!(&normalized, actual);
}

pub(super) fn two_source_udp_case(
    payload: &[u8],
) -> TestResult<(Case, ReconstructionReport, String, String)> {
    let mut case = Case::new();
    let frame_a = client_udp(payload)?;
    let frame_b = udp_frame(ALT_CLIENT_IP, ALT_SERVER_IP, 41_000, 53, b"WORLD")?;
    let src_a = add_packet_source(&mut case, "source-a.pcap", 1, &frame_a)?;
    let src_b = add_packet_source(&mut case, "source-b.pcap", 1, &frame_b)?;
    Ok((case, reconstruct(&[frame_a], &src_a)?, src_a, src_b))
}

pub(super) fn first_match(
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

pub(super) fn trace_sendto(endpoints: &str, payload: &[u8]) -> TestResult<TraceIoReport> {
    Ok(parse_strace(&strace_sendto_line(endpoints, payload))?)
}

pub(super) fn strace_tcp_bytes(direction: IoDirection, peer_port: u16, payload: &[u8]) -> Vec<u8> {
    strace_tcp_flow(direction, 40_000, peer_port, payload)
}

pub(super) fn strace_tcp_flow(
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

pub(super) fn tcp_hello_trace() -> TestResult<TraceIoReport> {
    Ok(parse_strace(&strace_tcp_bytes(
        IoDirection::OutOfProcess,
        443,
        b"HELLO",
    ))?)
}

pub(super) fn capture_source_id(case: &Case) -> TestResult<&str> {
    case.sources()
        .first()
        .map(|s| s.id.as_str())
        .ok_or_else(|| "capture source missing".into())
}

pub(super) fn synthetic_capture(duplicate: bool) -> TestResult<(Case, ReconstructionReport)> {
    let frames = synthetic_tcp_frames(duplicate)?;
    let (case, rec, _) = frames_case("controlled.pcap", &frames, 1)?;
    Ok((case, rec))
}

pub(super) fn frames_case(
    label: &str,
    frames: &[CapturedFrame],
    first_record: u32,
) -> TestResult<(Case, ReconstructionReport, String)> {
    let (case, source) = case_for_frames(label, frames, first_record)?;
    Ok((case, reconstruct(frames, &source)?, source))
}

pub(super) fn reconstruct(
    frames: &[CapturedFrame],
    source: &str,
) -> TestResult<ReconstructionReport> {
    let mut rec = Reconstructor::new();
    for (idx, frame) in frames.iter().enumerate() {
        rec.observe(u32::try_from(idx + 1)?, frame)?;
    }
    Ok(rec.finish_for_source(source, u64::try_from(frames.len())?)?)
}

pub(super) fn case_for_frames(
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

pub(super) fn add_packet_node(
    case: &mut Case,
    src: &str,
    pkt: u32,
    offset: u64,
    bytes: &[u8],
) -> TestResult {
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

pub(super) fn add_packet_source(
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

pub(super) fn synthetic_tcp_frames(duplicate: bool) -> TestResult<Vec<CapturedFrame>> {
    let mut frames = tcp_handshake_frames()?;
    frames.push(client_tcp(101, 0x18, b"HELLO")?);
    if duplicate {
        frames.push(client_tcp(106, 0x18, b"HELLO")?);
    }
    Ok(frames)
}

pub(super) fn tcp_handshake_frames() -> TestResult<Vec<CapturedFrame>> {
    Ok(vec![
        client_tcp(100, 0x02, b"")?,
        tcp_frame(SERVER_IP, CLIENT_IP, 443, 40_000, 500, 0x12, b"")?,
        client_tcp(101, 0x10, b"")?,
    ])
}

pub(super) fn raw_frame(bytes: Vec<u8>) -> TestResult<CapturedFrame> {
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

pub(super) fn ipv4_frame(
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

pub(super) fn client_tcp(seq: u32, flags: u8, payload: &[u8]) -> TestResult<CapturedFrame> {
    tcp_frame(CLIENT_IP, SERVER_IP, 40_000, 443, seq, flags, payload)
}

pub(super) fn tcp_frame(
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

pub(super) fn tcp_frame_with_ack(seq: u32, ack: u32) -> TestResult<CapturedFrame> {
    let frame = tcp_frame(SERVER_IP, CLIENT_IP, 443, 40_000, seq, 0x12, b"")?;
    let mut bytes = frame.bytes().to_vec();
    bytes
        .get_mut(42..46)
        .ok_or("missing TCP ack")?
        .copy_from_slice(&ack.to_be_bytes());
    Ok(CapturedFrame::new(bytes, frame.metadata().clone())?)
}

pub(super) fn client_udp(payload: &[u8]) -> TestResult<CapturedFrame> {
    udp_frame(CLIENT_IP, SERVER_IP, 40_000, 53, payload)
}

pub(super) fn udp_frame(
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

pub(super) fn udp6_frame(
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

pub(super) struct RewritingReader {
    pub(super) cursor: Cursor<Vec<u8>>,
    pub(super) rewinds: u8,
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

pub(super) fn many_mft_records(count: usize) -> Result<Vec<u8>, FixtureError> {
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
