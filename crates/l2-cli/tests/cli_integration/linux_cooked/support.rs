use l2_capture::{
    CaptureMetadata, CaptureTimestamp, CapturedFrame, Direction, FcsStatus, InterfaceId, LinkType,
    TimestampSource,
};
use l2_pcap::{InterfaceConfig, MAX_EVIDENCE_OUTPUT_BYTES, PcapNgWriter, TimestampResolution};
use serde_json::Value;
use std::{
    error::Error,
    io::Write,
    process::{Command, Output, Stdio},
};

pub(super) type TestResult<T = ()> = Result<T, Box<dyn Error>>;

pub(super) fn first_frame(output: &[u8]) -> TestResult<Value> {
    let line = output
        .split(|byte| *byte == b'\n')
        .next()
        .ok_or("missing frame")?;
    Ok(serde_json::from_slice(line)?)
}

pub(super) fn cooked(link_type: u16, ifindex: u32, ip: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    if link_type == 113 {
        // SLL1 stores the packet type and hardware address before the protocol
        bytes.extend_from_slice(&0_u16.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&6_u16.to_be_bytes());
        bytes.extend_from_slice(&[2, 3, 4, 5, 6, 7, 0, 0]);
        bytes.extend_from_slice(&0x0800_u16.to_be_bytes());
    } else {
        // SLL2 carries a separate host interface index in its fixed header
        bytes.extend_from_slice(&0x0800_u16.to_be_bytes());
        bytes.extend_from_slice(&0_u16.to_be_bytes());
        bytes.extend_from_slice(&ifindex.to_be_bytes());
        bytes.extend_from_slice(&1_u16.to_be_bytes());
        bytes.extend_from_slice(&[0, 6, 2, 3, 4, 5, 6, 7, 0, 0]);
    }
    bytes.extend_from_slice(ip);
    bytes
}

pub(super) fn ipv4(protocol: u8, payload: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = vec![0x45, 0];
    bytes.extend_from_slice(&u16::try_from(20 + payload.len())?.to_be_bytes());
    bytes.extend_from_slice(&[
        0, 0, 0, 0, 64, protocol, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
    ]);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

#[cfg(feature = "workbench")]
pub(super) fn ipv6(protocol: u8, payload: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = vec![0x60, 0, 0, 0];
    bytes.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
    bytes.extend_from_slice(&[protocol, 64]);
    bytes.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    bytes.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

pub(super) fn tcp(sequence: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x9c, 0x40, 0x9c, 0x41];
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(payload);
    bytes
}

pub(super) fn udp(payload: &[u8]) -> TestResult<Vec<u8>> {
    let mut bytes = vec![0xa4, 0x10, 0, 53];
    bytes.extend_from_slice(&u16::try_from(8 + payload.len())?.to_be_bytes());
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}

pub(super) fn dns_query() -> Vec<u8> {
    vec![
        0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm',
        b'p', b'l', b'e', 0, 0, 1, 0, 1,
    ]
}

pub(super) fn classic(link_type: u16, records: &[(&[u8], u32)]) -> TestResult<Vec<u8>> {
    let mut bytes = crate::pcap_support::empty_pcap_with_link_type(u32::from(link_type));
    for (record, original_len) in records {
        crate::pcap_support::append_pcap_record_with_orig_len(
            &mut bytes,
            0,
            0,
            *original_len,
            record,
        )?;
    }
    Ok(bytes)
}

pub(super) fn pcapng(records: &[(u32, u16, &[u8], usize)]) -> TestResult<Vec<u8>> {
    let mut writer = PcapNgWriter::new(Vec::new(), MAX_EVIDENCE_OUTPUT_BYTES)?;
    let mut interfaces = Vec::new();
    // Each capture interface gets an independent link type declaration
    for &(index, raw_type, _, _) in records {
        if !interfaces.contains(&index) {
            let link_type = LinkType::from_raw(raw_type);
            writer.add_interface(
                InterfaceId { section: 0, index },
                InterfaceConfig::new_with_link_type(
                    link_type,
                    65_535,
                    TimestampResolution::MICROSECOND,
                    0,
                    FcsStatus::Unknown,
                )?,
            )?;
            interfaces.push(index);
        }
    }
    for &(index, raw_type, bytes, original_len) in records {
        let interface = InterfaceId { section: 0, index };
        let metadata = CaptureMetadata::new(
            interface,
            u32::try_from(original_len)?,
            None,
            Some(CaptureTimestamp::new(
                0,
                TimestampResolution::MICROSECOND,
                0,
                TimestampSource::Unknown,
            )),
            Direction::Unknown,
            None,
            FcsStatus::Unknown,
        )
        .with_link_type(LinkType::from_raw(raw_type));
        writer.write_frame(&CapturedFrame::new(bytes.to_vec(), metadata)?)?;
    }
    writer.finish()?;
    Ok(writer.into_inner())
}

pub(super) fn run(args: &[&str], capture: &[u8]) -> TestResult<Output> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_l2solver"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("missing stdin")?;
    stdin.write_all(capture)?;
    drop(stdin);
    Ok(child.wait_with_output()?)
}
