use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{Limits, discovery::DiscoveryMonitor, stp::StpMonitor};
use l2_active_linux::InterfaceSelector;
use serde_json::{Value, json};

use crate::{
    ActiveOutcome, OutputFormat, listen_output,
    mock_link::{MockLink, captured},
};

const ETHERNET_LENGTH_OFFSET: usize = 12;
const STP_VERSION_OFFSET: usize = 19;
const STP_TYPE_OFFSET: usize = 20;
const STP_FLAGS_OFFSET: usize = 21;

const STP_CONFIG: &[u8] = include_bytes!("../../../l2-active/tests/fixtures/stp-configuration.bin");
const LLDP_ADV: &[u8] = include_bytes!("../../../l2-active/tests/fixtures/lldp-advertisement.bin");

// Independently checked CDPv2/v3 fixtures matching l2-active discovery tests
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

#[derive(Clone, Copy)]
enum Protocol {
    Stp,
    Discovery,
}

fn collect_listen(
    protocol: Protocol,
    frames: &[&[u8]],
    loss: Option<u64>,
    expected: ActiveOutcome,
) -> Result<(Value, String), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(20), 8, 1024)?;
    let frames = frames
        .iter()
        .map(|bytes| captured(bytes))
        .collect::<Result<Vec<_>, _>>()?;
    let mut link = MockLink::listen(frames)?;
    link.loss = loss;
    let selector = InterfaceSelector::new("test0")?;
    let mut json_out = Vec::new();
    let mut text_out = Vec::new();
    match protocol {
        Protocol::Stp => {
            let report = StpMonitor::new(limits).run(&mut link, &AtomicBool::new(false))?;
            assert_eq!(
                listen_output::write_stp(
                    &selector,
                    None,
                    limits,
                    &report,
                    None,
                    OutputFormat::Json,
                    &mut json_out,
                )?,
                expected
            );
            listen_output::write_stp(
                &selector,
                None,
                limits,
                &report,
                None,
                OutputFormat::Text,
                &mut text_out,
            )?;
        }
        Protocol::Discovery => {
            let report = DiscoveryMonitor::new(limits).run(&mut link, &AtomicBool::new(false))?;
            assert_eq!(
                listen_output::write_discovery(
                    &selector,
                    None,
                    limits,
                    &report,
                    None,
                    OutputFormat::Json,
                    &mut json_out,
                )?,
                expected
            );
            listen_output::write_discovery(
                &selector,
                None,
                limits,
                &report,
                None,
                OutputFormat::Text,
                &mut text_out,
            )?;
        }
    }
    Ok((
        serde_json::from_slice(&json_out)?,
        String::from_utf8(text_out)?,
    ))
}

fn stp_json(bytes: &[u8]) -> Result<Value, Box<dyn Error>> {
    Ok(collect_listen(Protocol::Stp, &[bytes], Some(0), ActiveOutcome::Completed)?.0)
}

fn discovery_json(bytes: &[u8], expected: ActiveOutcome) -> Result<Value, Box<dyn Error>> {
    Ok(collect_listen(Protocol::Discovery, &[bytes], Some(0), expected)?.0)
}

fn assert_obs0_frame(value: &Value, expected: &[u8]) -> Result<(), Box<dyn Error>> {
    let obs = value
        .pointer("/observations/0")
        .ok_or("missing observation 0")?;
    crate::fixture_assert::frame_hex(obs, expected)
}

fn cdp_frame(tlvs: &[&[u8]], checksum: [u8; 2], hold: u8) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut frame = CDP.to_vec();
    for tlv in tlvs {
        frame.extend_from_slice(tlv);
    }
    let length = u16::try_from(frame.len() - 14)?;
    frame
        .get_mut(ETHERNET_LENGTH_OFFSET..ETHERNET_LENGTH_OFFSET + 2)
        .ok_or("missing Ethernet length")?
        .copy_from_slice(&length.to_be_bytes());
    *frame.get_mut(23).ok_or("missing hold time")? = hold;
    frame
        .get_mut(24..26)
        .ok_or("missing CDP checksum")?
        .copy_from_slice(&checksum);
    Ok(frame)
}

fn assert_cdp_identity(value: &Value, hold: u64, disposition: &str) {
    for (pointer, expected) in [
        ("/observations/0/protocol", json!("cdp")),
        ("/observations/0/advertised_hold_seconds", json!(hold)),
        ("/observations/0/device_hex", json!("7377697463682d61")),
        ("/observations/0/port_hex", json!("4769312f302f31")),
        ("/observations/0/disposition", json!(disposition)),
    ] {
        assert_eq!(value.pointer(pointer), Some(&expected), "{pointer}");
    }
}

#[test]
fn cdp_fixture_without_capabilities() -> Result<(), Box<dyn Error>> {
    let value = discovery_json(CDP, ActiveOutcome::Completed)?;
    assert_cdp_identity(&value, 120, "advertisement");
    assert!(value.pointer("/observations/0/capabilities_raw").is_none());
    assert_obs0_frame(&value, CDP)
}

#[test]
fn cdp_unsupported_version() -> Result<(), Box<dyn Error>> {
    let value = discovery_json(CDP_V3, ActiveOutcome::Incomplete)?;
    for (pointer, expected) in [
        ("/status", json!("inconclusive")),
        ("/completion", json!("incomplete")),
        ("/observations/0/disposition", json!("unsupported")),
        ("/observations/0/unsupported_version", json!(3)),
        ("/observations/0/device_hex", Value::Null),
    ] {
        assert_eq!(value.pointer(pointer), Some(&expected), "{pointer}");
    }
    assert_obs0_frame(&value, CDP_V3)
}

#[test]
fn cdp_capabilities_values() -> Result<(), Box<dyn Error>> {
    // Checksums were calculated independently for each complete CDP packet
    for (tlv, checksum, expected) in [
        (CDP_ZERO, [0xa9, 0xef], 0_u64),
        (CDP_HIGH, [0xa9, 0x6e], 2_147_483_649),
    ] {
        let value = discovery_json(&cdp_frame(&[tlv], checksum, 120)?, ActiveOutcome::Completed)?;
        assert_cdp_identity(&value, 120, "advertisement");
        assert_eq!(
            value.pointer("/observations/0/capabilities_raw"),
            Some(&json!(expected))
        );
    }
    Ok(())
}

#[test]
fn cdp_ambiguous_capabilities() -> Result<(), Box<dyn Error>> {
    let long: &[u8] = &[0, 4, 0, 9, 1, 2, 3, 4, 5];
    for (tlvs, checksum) in [
        (&[CDP_SHORT][..], [0xa8, 0xeb]),
        (&[long], [0xa2, 0xe6]),
        (&[CDP_HIGH, CDP_SHORT], [0x9b, 0x6b]),
        (&[CDP_SHORT, CDP_HIGH], [0x28, 0xde]),
        (&[CDP_HIGH, CDP_ZERO], [0x9c, 0x6f]),
        (&[CDP_HIGH, CDP_SHORT, CDP_ZERO], [0x9b, 0x5f]),
    ] {
        let value = discovery_json(&cdp_frame(tlvs, checksum, 120)?, ActiveOutcome::Completed)?;
        assert_cdp_identity(&value, 120, "advertisement");
        assert!(value.pointer("/observations/0/capabilities_raw").is_none());
    }
    Ok(())
}

#[test]
fn cdp_withdrawal_capabilities() -> Result<(), Box<dyn Error>> {
    let frame = cdp_frame(&[CDP_HIGH], [0xa9, 0xe6], 0)?;
    let value = discovery_json(&frame, ActiveOutcome::Completed)?;
    assert_cdp_identity(&value, 0, "withdrawal");
    assert_eq!(
        value.pointer("/observations/0/capabilities_raw"),
        Some(&json!(2_147_483_649_u64))
    );
    Ok(())
}

#[test]
fn stp_root_and_timers() -> Result<(), Box<dyn Error>> {
    let value = stp_json(STP_CONFIG)?;
    crate::fixture_assert::sampled_non_vlan_scope(&value);
    assert!(value.pointer("/rx/post_send_packets").is_none());
    for (pointer, expected) in [
        (
            "/observations/0/decoded/root/mac",
            json!("02:11:22:33:44:55"),
        ),
        ("/observations/0/decoded/timers/hello_ticks", json!(512)),
        (
            "/observations/0/decoded/timers/ticks_per_second",
            json!(256),
        ),
        ("/rx/collection_packets", json!(1)),
    ] {
        assert_eq!(value.pointer(pointer), Some(&expected), "{pointer}");
    }
    assert_obs0_frame(&value, STP_CONFIG)
}

#[test]
fn stp_flags_preserve_values() -> Result<(), Box<dyn Error>> {
    let mut zero_flags = STP_CONFIG.to_vec();
    *zero_flags
        .get_mut(STP_FLAGS_OFFSET)
        .ok_or("missing STP flags")? = 0;

    let mut rstp = STP_CONFIG.to_vec();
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

    let mut rstp_zero = rstp.clone();
    *rstp_zero
        .get_mut(STP_FLAGS_OFFSET)
        .ok_or("missing STP flags")? = 0;

    for (frame, expected_flags) in [
        (STP_CONFIG, 129),
        (zero_flags.as_slice(), 0),
        (rstp.as_slice(), 126),
        (rstp_zero.as_slice(), 0),
    ] {
        let value = stp_json(frame)?;
        assert_eq!(
            value.pointer("/observations/0/decoded/flags_raw"),
            Some(&json!(expected_flags))
        );
    }
    Ok(())
}

#[test]
fn stp_tcn_omits_flags() -> Result<(), Box<dyn Error>> {
    let mut tcn = STP_CONFIG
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
        value.pointer("/observations/0/disposition"),
        Some(&json!("decoded"))
    );
    assert_eq!(
        value.pointer("/observations/0/decoded/bpdu_type"),
        Some(&json!(128))
    );
    assert!(value.pointer("/observations/0/decoded/flags_raw").is_none());
    Ok(())
}

#[test]
fn unknown_capture_quality_retains_identity() -> Result<(), Box<dyn Error>> {
    let (value, text) = collect_listen(
        Protocol::Discovery,
        &[LLDP_ADV],
        None,
        ActiveOutcome::Incomplete,
    )?;
    assert!(value.pointer("/observations/0/capabilities_raw").is_none());
    for (pointer, expected) in [
        ("/status", json!("observed")),
        ("/completion", json!("incomplete")),
        ("/observations/0/protocol", json!("lldp")),
        (
            "/observations/0/device_hex",
            json!("07696e646570656e64656e742d737769746368"),
        ),
        ("/observations/0/port_hex", json!("054769312f302f31")),
        ("/observations/0/advertised_hold_seconds", json!(120)),
    ] {
        assert_eq!(value.pointer(pointer), Some(&expected), "{pointer}");
    }
    assert_obs0_frame(&value, LLDP_ADV)?;
    assert!(text.contains("completion: incomplete"));
    assert!(!text.contains('\u{1b}'));
    Ok(())
}

#[test]
fn parser_limit_keeps_evidence_incomplete() -> Result<(), Box<dyn Error>> {
    let mut limited = LLDP_ADV.get(..14).ok_or("short Ethernet fixture")?.to_vec();
    for _ in 0..129 {
        limited.extend_from_slice(&[0xfe, 0]);
    }
    limited.extend_from_slice(&[0, 0]);
    let (value, _) = collect_listen(
        Protocol::Discovery,
        &[LLDP_ADV, &limited],
        Some(0),
        ActiveOutcome::Incomplete,
    )?;
    assert_eq!(value.get("status"), Some(&json!("observed")));
    assert_eq!(value.get("completion"), Some(&json!("incomplete")));
    assert_eq!(
        value.pointer("/observations/1/disposition"),
        Some(&json!("parser_limit"))
    );
    assert_eq!(
        value
            .get("observations")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(2)
    );
    Ok(())
}

#[test]
fn stp_mixed_dispositions_incomplete() -> Result<(), Box<dyn Error>> {
    let mut unsupported = STP_CONFIG.to_vec();
    *unsupported
        .get_mut(STP_VERSION_OFFSET)
        .ok_or("missing STP version")? = 3;
    let malformed = STP_CONFIG
        .get(..STP_FLAGS_OFFSET)
        .ok_or("missing STP header")?
        .to_vec();
    let (value, _) = collect_listen(
        Protocol::Stp,
        &[STP_CONFIG, &unsupported, &malformed],
        Some(0),
        ActiveOutcome::Incomplete,
    )?;
    for (pointer, expected) in [
        ("/status", json!("observed")),
        ("/observations/1/disposition", json!("unsupported")),
        ("/observations/1/decoded", Value::Null),
        ("/observations/2/disposition", json!("malformed")),
        ("/observations/2/decoded", Value::Null),
    ] {
        assert_eq!(value.pointer(pointer), Some(&expected), "{pointer}");
    }
    assert_obs0_frame(&value, STP_CONFIG)
}

#[test]
fn silent_listeners_are_inconclusive() -> Result<(), Box<dyn Error>> {
    let (stp, _) = collect_listen(Protocol::Stp, &[], Some(0), ActiveOutcome::Incomplete)?;
    assert_eq!(stp.get("status"), Some(&json!("inconclusive")));
    assert_eq!(stp.pointer("/tx/accepted_packets"), Some(&json!(0)));

    let (discovery, _) =
        collect_listen(Protocol::Discovery, &[], Some(0), ActiveOutcome::Incomplete)?;
    assert_eq!(discovery.get("authenticated"), Some(&json!(false)));
    assert_eq!(
        discovery
            .get("observations")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0)
    );
    Ok(())
}
