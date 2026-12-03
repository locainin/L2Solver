use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{Limits, discovery::DiscoveryMonitor, stp::StpMonitor};
use l2_active_linux::InterfaceSelector;

use super::Link;
use crate::{ActiveOutcome, OutputFormat, listen_output};

const ETHERNET_LENGTH_OFFSET: usize = 12;
const STP_VERSION_OFFSET: usize = 19;
const STP_TYPE_OFFSET: usize = 20;
const STP_FLAGS_OFFSET: usize = 21;

// This is the same independently checked CDP frame used by discovery tests
const CDP_ETHERNET_LENGTH_OFFSET: usize = 12;
const CDP: &[u8] = &[
    1, 0, 0x0c, 0xcc, 0xcc, 0xcc, 2, 0, 0, 0, 0, 1, 0, 0x23, 0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0, 2,
    0x78, 0xe6, 0xbe, 0, 1, 0, 0x0c, b's', b'w', b'i', b't', b'c', b'h', b'-', b'a', 0, 3, 0, 0x0b,
    b'G', b'i', b'1', b'/', b'0', b'/', b'1',
];
const CDP_V3: &[u8] = &[
    1, 0, 0x0c, 0xcc, 0xcc, 0xcc, 2, 0, 0, 0, 0, 1, 0, 0x17, 0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0, 3,
    0x78, 0x98, 0x92, 0, 1, 0, 6, b'd', b'e', 0, 3, 0, 5, 0x81,
];
const CDP_ZERO: &[u8] = &[0, 4, 0, 8, 0, 0, 0, 0];
const CDP_HIGH: &[u8] = &[0, 4, 0, 8, 0x80, 0, 0, 1];
const CDP_SHORT: &[u8] = &[0, 4, 0, 7, 1, 2, 3];

fn captured(bytes: &[u8]) -> Result<l2_capture::CapturedFrame, Box<dyn Error>> {
    use l2_capture::{CaptureMetadata, Direction, FcsStatus, InterfaceId};
    let metadata = CaptureMetadata::new(
        InterfaceId {
            section: 0,
            index: 5,
        },
        u32::try_from(bytes.len())?,
        None,
        None,
        Direction::Inbound,
        None,
        FcsStatus::Absent,
    )
    .with_linux_interface(l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?);
    Ok(l2_capture::CapturedFrame::new(bytes.to_vec(), metadata)?)
}

fn stp_json(bytes: &[u8]) -> Result<serde_json::Value, Box<dyn Error>> {
    let identity = l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?;
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let report = StpMonitor::new(limits).run(
        &mut Link {
            identity,
            frames: std::collections::VecDeque::from([captured(bytes)?]),
            loss: Some(0),
            backlog: Some(false),
        },
        &AtomicBool::new(false),
    )?;
    let mut output = Vec::new();
    assert_eq!(
        listen_output::write_stp(
            &InterfaceSelector::new("test0")?,
            None,
            limits,
            &report,
            None,
            OutputFormat::Json,
            &mut output
        )?,
        ActiveOutcome::Completed
    );
    Ok(serde_json::from_slice(&output)?)
}

fn discovery_json(bytes: &[u8]) -> Result<serde_json::Value, Box<dyn Error>> {
    discovery_json_outcome(bytes, ActiveOutcome::Completed)
}

fn discovery_json_outcome(
    bytes: &[u8],
    expected: ActiveOutcome,
) -> Result<serde_json::Value, Box<dyn Error>> {
    let identity = l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?;
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let report = DiscoveryMonitor::new(limits).run(
        &mut Link {
            identity,
            frames: std::collections::VecDeque::from([captured(bytes)?]),
            loss: Some(0),
            backlog: Some(false),
        },
        &AtomicBool::new(false),
    )?;
    let mut output = Vec::new();
    assert_eq!(
        listen_output::write_discovery(
            &InterfaceSelector::new("test0")?,
            None,
            limits,
            &report,
            None,
            OutputFormat::Json,
            &mut output,
        )?,
        expected
    );
    Ok(serde_json::from_slice(&output)?)
}

fn cdp_frame(tlvs: &[&[u8]], checksum: [u8; 2], hold: u8) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut frame = CDP.to_vec();
    for tlv in tlvs {
        frame.extend_from_slice(tlv);
    }
    let length = u16::try_from(frame.len() - 14)?;
    frame
        .get_mut(CDP_ETHERNET_LENGTH_OFFSET..CDP_ETHERNET_LENGTH_OFFSET + 2)
        .ok_or("missing Ethernet length")?
        .copy_from_slice(&length.to_be_bytes());
    *frame.get_mut(23).ok_or("missing hold time")? = hold;
    frame
        .get_mut(24..26)
        .ok_or("missing CDP checksum")?
        .copy_from_slice(&checksum);
    Ok(frame)
}

fn assert_cdp_identity(value: &serde_json::Value, hold: u64, disposition: &str) {
    assert_eq!(
        value
            .pointer("/observations/0/protocol")
            .and_then(serde_json::Value::as_str),
        Some("cdp")
    );
    assert_eq!(
        value
            .pointer("/observations/0/advertised_hold_seconds")
            .and_then(serde_json::Value::as_u64),
        Some(hold)
    );
    assert_eq!(
        value
            .pointer("/observations/0/device_hex")
            .and_then(serde_json::Value::as_str),
        Some("7377697463682d61")
    );
    assert_eq!(
        value
            .pointer("/observations/0/port_hex")
            .and_then(serde_json::Value::as_str),
        Some("4769312f302f31")
    );
    assert_eq!(
        value
            .pointer("/observations/0/disposition")
            .and_then(serde_json::Value::as_str),
        Some(disposition)
    );
}

#[test]
fn cdp_fixture_without_capabilities() -> Result<(), Box<dyn Error>> {
    let value = discovery_json(CDP)?;
    assert_cdp_identity(&value, 120, "advertisement");
    assert!(value.pointer("/observations/0/capabilities_raw").is_none());
    assert_frame_bytes(&value, CDP)?;
    Ok(())
}

#[test]
fn cdp_unsupported_version() -> Result<(), Box<dyn Error>> {
    let value = discovery_json_outcome(CDP_V3, ActiveOutcome::Incomplete)?;
    assert_eq!(
        value.get("status").and_then(serde_json::Value::as_str),
        Some("inconclusive")
    );
    assert_eq!(
        value.get("completion").and_then(serde_json::Value::as_str),
        Some("incomplete")
    );
    assert_eq!(
        value
            .pointer("/observations/0/disposition")
            .and_then(serde_json::Value::as_str),
        Some("unsupported")
    );
    assert_eq!(
        value
            .pointer("/observations/0/unsupported_version")
            .and_then(serde_json::Value::as_u64),
        Some(3)
    );
    assert_eq!(
        value.pointer("/observations/0/device_hex"),
        Some(&serde_json::Value::Null)
    );
    assert_frame_bytes(&value, CDP_V3)?;
    Ok(())
}

#[test]
fn cdp_capabilities_values() -> Result<(), Box<dyn Error>> {
    // Checksums were calculated independently for each complete CDP packet
    for (tlv, checksum, expected) in [
        (CDP_ZERO, [0xa9, 0xef], 0),
        (CDP_HIGH, [0xa9, 0x6e], 2_147_483_649),
    ] {
        let value = discovery_json(&cdp_frame(&[tlv], checksum, 120)?)?;
        assert_cdp_identity(&value, 120, "advertisement");
        assert_eq!(
            value
                .pointer("/observations/0/capabilities_raw")
                .and_then(serde_json::Value::as_u64),
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn cdp_ambiguous_capabilities() -> Result<(), Box<dyn Error>> {
    let long: &[u8] = &[0, 4, 0, 9, 1, 2, 3, 4, 5];
    for (tlvs, checksum) in [
        (vec![CDP_SHORT], [0xa8, 0xeb]),
        (vec![long], [0xa2, 0xe6]),
        (vec![CDP_HIGH, CDP_SHORT], [0x9b, 0x6b]),
        (vec![CDP_SHORT, CDP_HIGH], [0x28, 0xde]),
        (vec![CDP_HIGH, CDP_ZERO], [0x9c, 0x6f]),
        (vec![CDP_HIGH, CDP_SHORT, CDP_ZERO], [0x9b, 0x5f]),
    ] {
        let value = discovery_json(&cdp_frame(&tlvs, checksum, 120)?)?;
        assert_cdp_identity(&value, 120, "advertisement");
        assert!(value.pointer("/observations/0/capabilities_raw").is_none());
    }
    Ok(())
}

#[test]
fn cdp_withdrawal_capabilities() -> Result<(), Box<dyn Error>> {
    let frame = cdp_frame(&[CDP_HIGH], [0xa9, 0xe6], 0)?;
    let value = discovery_json(&frame)?;
    assert_cdp_identity(&value, 0, "withdrawal");
    assert_eq!(
        value
            .pointer("/observations/0/capabilities_raw")
            .and_then(serde_json::Value::as_u64),
        Some(2_147_483_649)
    );
    Ok(())
}

#[test]
fn stp_root_and_timers() -> Result<(), Box<dyn Error>> {
    let bytes = include_bytes!("../../../l2-active/tests/fixtures/stp-configuration.bin");
    let value = stp_json(bytes)?;
    crate::fixture_assert::sampled_non_vlan_scope(&value);
    assert_eq!(
        value
            .pointer("/observations/0/decoded/root/mac")
            .and_then(serde_json::Value::as_str),
        Some("02:11:22:33:44:55")
    );
    assert_eq!(
        value
            .pointer("/observations/0/decoded/timers/hello_ticks")
            .and_then(serde_json::Value::as_u64),
        Some(512)
    );
    assert_eq!(
        value
            .pointer("/observations/0/decoded/timers/ticks_per_second")
            .and_then(serde_json::Value::as_u64),
        Some(256)
    );
    assert_frame_bytes(&value, bytes)?;
    assert!(value.pointer("/rx/post_send_packets").is_none());
    assert_eq!(
        value
            .pointer("/rx/collection_packets")
            .and_then(serde_json::Value::as_u64),
        Some(1)
    );
    Ok(())
}

#[test]
fn stp_flags_preserve_values() -> Result<(), Box<dyn Error>> {
    let configuration = include_bytes!("../../../l2-active/tests/fixtures/stp-configuration.bin");
    let value = stp_json(configuration)?;
    assert_eq!(
        value
            .pointer("/observations/0/decoded/flags_raw")
            .and_then(serde_json::Value::as_u64),
        Some(129)
    );

    let mut zero_flags = configuration.to_vec();
    *zero_flags
        .get_mut(STP_FLAGS_OFFSET)
        .ok_or("missing STP flags")? = 0;
    let value = stp_json(&zero_flags)?;
    assert_eq!(
        value
            .pointer("/observations/0/decoded/flags_raw")
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );

    let mut rstp = configuration.to_vec();
    rstp.get_mut(ETHERNET_LENGTH_OFFSET..ETHERNET_LENGTH_OFFSET + 2)
        .ok_or("missing Ethernet length")?
        .copy_from_slice(&39_u16.to_be_bytes());
    *rstp
        .get_mut(STP_VERSION_OFFSET)
        .ok_or("missing STP version")? = 2;
    *rstp.get_mut(STP_TYPE_OFFSET).ok_or("missing STP type")? = 2;
    *rstp.get_mut(STP_FLAGS_OFFSET).ok_or("missing STP flags")? = 0x7e;
    // RSTP carries a one-byte version extension after the shared tree fields
    rstp.push(0);
    let value = stp_json(&rstp)?;
    assert_eq!(
        value
            .pointer("/observations/0/decoded/flags_raw")
            .and_then(serde_json::Value::as_u64),
        Some(126)
    );

    *rstp.get_mut(STP_FLAGS_OFFSET).ok_or("missing STP flags")? = 0;
    let value = stp_json(&rstp)?;
    assert_eq!(
        value
            .pointer("/observations/0/decoded/flags_raw")
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );
    Ok(())
}

#[test]
fn stp_tcn_omits_flags() -> Result<(), Box<dyn Error>> {
    let configuration = include_bytes!("../../../l2-active/tests/fixtures/stp-configuration.bin");
    let mut tcn = configuration
        .get(..STP_FLAGS_OFFSET)
        .ok_or("missing STP header")?
        .to_vec();
    tcn.get_mut(ETHERNET_LENGTH_OFFSET..ETHERNET_LENGTH_OFFSET + 2)
        .ok_or("missing Ethernet length")?
        .copy_from_slice(&9_u16.to_be_bytes());
    *tcn.get_mut(STP_TYPE_OFFSET).ok_or("missing STP type")? = 0x80;
    // Padding remains observable without inventing a flags byte for a TCN
    tcn.extend_from_slice(&[0xaa, 0xbb]);

    let value = stp_json(&tcn)?;
    assert_eq!(
        value
            .pointer("/observations/0/disposition")
            .and_then(serde_json::Value::as_str),
        Some("decoded")
    );
    assert_eq!(
        value
            .pointer("/observations/0/decoded/bpdu_type")
            .and_then(serde_json::Value::as_u64),
        Some(128)
    );
    assert!(value.pointer("/observations/0/decoded/flags_raw").is_none());
    Ok(())
}

#[test]
fn unknown_capture_quality_retains_identity() -> Result<(), Box<dyn Error>> {
    let bytes = include_bytes!("../../../l2-active/tests/fixtures/lldp-advertisement.bin");
    let identity = l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?;
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let report = DiscoveryMonitor::new(limits).run(
        &mut Link {
            identity,
            frames: std::collections::VecDeque::from([captured(bytes)?]),
            loss: None,
            backlog: Some(false),
        },
        &AtomicBool::new(false),
    )?;
    let selector = InterfaceSelector::new("test0")?;
    let mut output = Vec::new();
    assert_eq!(
        listen_output::write_discovery(
            &selector,
            None,
            limits,
            &report,
            None,
            OutputFormat::Json,
            &mut output
        )?,
        ActiveOutcome::Incomplete
    );
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        value.get("status").and_then(serde_json::Value::as_str),
        Some("observed")
    );
    assert_eq!(
        value.get("completion").and_then(serde_json::Value::as_str),
        Some("incomplete")
    );
    assert_eq!(
        value
            .pointer("/observations/0/protocol")
            .and_then(serde_json::Value::as_str),
        Some("lldp")
    );
    assert_eq!(
        value
            .pointer("/observations/0/device_hex")
            .and_then(serde_json::Value::as_str),
        Some("07696e646570656e64656e742d737769746368")
    );
    assert_eq!(
        value
            .pointer("/observations/0/port_hex")
            .and_then(serde_json::Value::as_str),
        Some("054769312f302f31")
    );
    assert_eq!(
        value
            .pointer("/observations/0/advertised_hold_seconds")
            .and_then(serde_json::Value::as_u64),
        Some(120)
    );
    assert!(value.pointer("/observations/0/capabilities_raw").is_none());
    assert_frame_bytes(&value, bytes)?;
    output.clear();
    listen_output::write_discovery(
        &selector,
        None,
        limits,
        &report,
        None,
        OutputFormat::Text,
        &mut output,
    )?;
    let text = String::from_utf8(output)?;
    assert!(text.contains("completion: incomplete"));
    assert!(!text.contains('\u{1b}'));
    Ok(())
}

fn assert_frame_bytes(value: &serde_json::Value, expected: &[u8]) -> Result<(), Box<dyn Error>> {
    let hex = value
        .pointer("/observations/0/frame_hex")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing frame hex")?;
    let bytes: Vec<u8> = hex
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair)?;
            Ok(u8::from_str_radix(pair, 16)?)
        })
        .collect::<Result<_, Box<dyn Error>>>()?;
    assert_eq!(bytes, expected);
    Ok(())
}

#[test]
fn parser_limit_keeps_evidence_incomplete() -> Result<(), Box<dyn Error>> {
    let valid = include_bytes!("../../../l2-active/tests/fixtures/lldp-advertisement.bin");
    let mut limited = valid.get(..14).ok_or("short Ethernet fixture")?.to_vec();
    for _ in 0..129 {
        limited.extend_from_slice(&[0xfe, 0]);
    }
    limited.extend_from_slice(&[0, 0]);
    let identity = l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?;
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let report = DiscoveryMonitor::new(limits).run(
        &mut Link {
            identity,
            frames: std::collections::VecDeque::from([captured(valid)?, captured(&limited)?]),
            loss: Some(0),
            backlog: Some(false),
        },
        &AtomicBool::new(false),
    )?;
    let mut output = Vec::new();
    assert_eq!(
        listen_output::write_discovery(
            &InterfaceSelector::new("test0")?,
            None,
            limits,
            &report,
            None,
            OutputFormat::Json,
            &mut output
        )?,
        ActiveOutcome::Incomplete
    );
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        value.get("status").and_then(serde_json::Value::as_str),
        Some("observed")
    );
    assert_eq!(
        value.get("completion").and_then(serde_json::Value::as_str),
        Some("incomplete")
    );
    assert_eq!(
        value
            .pointer("/observations/1/disposition")
            .and_then(serde_json::Value::as_str),
        Some("parser_limit")
    );
    assert_eq!(
        value
            .get("observations")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    Ok(())
}

#[test]
fn stp_mixed_dispositions_incomplete() -> Result<(), Box<dyn Error>> {
    let valid = include_bytes!("../../../l2-active/tests/fixtures/stp-configuration.bin");
    let mut unsupported = valid.to_vec();
    *unsupported.get_mut(19).ok_or("missing STP version")? = 3;
    let malformed = valid
        .get(..STP_FLAGS_OFFSET)
        .ok_or("missing STP header")?
        .to_vec();
    let identity = l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?;
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let report = StpMonitor::new(limits).run(
        &mut Link {
            identity,
            frames: std::collections::VecDeque::from([
                captured(valid)?,
                captured(&unsupported)?,
                captured(&malformed)?,
            ]),
            loss: Some(0),
            backlog: Some(false),
        },
        &AtomicBool::new(false),
    )?;
    let mut output = Vec::new();
    assert_eq!(
        listen_output::write_stp(
            &InterfaceSelector::new("test0")?,
            None,
            limits,
            &report,
            None,
            OutputFormat::Json,
            &mut output
        )?,
        ActiveOutcome::Incomplete
    );
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        value.get("status").and_then(serde_json::Value::as_str),
        Some("observed")
    );
    assert_eq!(
        value
            .pointer("/observations/1/disposition")
            .and_then(serde_json::Value::as_str),
        Some("unsupported")
    );
    assert!(
        value
            .pointer("/observations/1/decoded")
            .is_some_and(serde_json::Value::is_null)
    );
    assert_eq!(
        value
            .pointer("/observations/2/disposition")
            .and_then(serde_json::Value::as_str),
        Some("malformed")
    );
    assert!(
        value
            .pointer("/observations/2/decoded")
            .is_some_and(serde_json::Value::is_null)
    );
    assert_frame_bytes(&value, valid)?;
    Ok(())
}

#[test]
fn silent_listeners_are_inconclusive() -> Result<(), Box<dyn Error>> {
    let identity = l2_capture::LinuxInterfaceIdentity::new(1, 2, 3, 4, 5)?;
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let selector = InterfaceSelector::new("test0")?;
    let stp = StpMonitor::new(limits).run(
        &mut Link {
            identity,
            frames: std::collections::VecDeque::new(),
            loss: Some(0),
            backlog: Some(false),
        },
        &AtomicBool::new(false),
    )?;
    let discovery = DiscoveryMonitor::new(limits).run(
        &mut Link {
            identity,
            frames: std::collections::VecDeque::new(),
            loss: Some(0),
            backlog: Some(false),
        },
        &AtomicBool::new(false),
    )?;
    let mut output = Vec::new();
    assert_eq!(
        listen_output::write_stp(
            &selector,
            None,
            limits,
            &stp,
            None,
            OutputFormat::Json,
            &mut output
        )?,
        ActiveOutcome::Incomplete
    );
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        value.get("status").and_then(serde_json::Value::as_str),
        Some("inconclusive")
    );
    assert_eq!(
        value
            .pointer("/tx/accepted_packets")
            .and_then(serde_json::Value::as_u64),
        Some(0)
    );
    output.clear();
    assert_eq!(
        listen_output::write_discovery(
            &selector,
            None,
            limits,
            &discovery,
            None,
            OutputFormat::Json,
            &mut output
        )?,
        ActiveOutcome::Incomplete
    );
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(
        value
            .get("authenticated")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(
        value
            .get("observations")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    Ok(())
}
