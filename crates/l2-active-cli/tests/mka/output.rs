use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{Limits, ReceiveEvent, mka::MkaPostureProbe};
use l2_core::MacAddress;

use crate::{
    ActiveOutcome, Dot1xProbeArgs, InterfaceSessionArgs, OutputFormat, SessionArgs,
    test_support::{self, Link},
};

#[test]
fn json_reports_posture_without_raw_mka_or_key_material() -> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let peer = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let limits = Limits::new(Duration::from_millis(20), 32, 65_536)?;
    let probe = MkaPostureProbe::new(source, limits)?;
    let frame = mka_frame(peer);
    let mut link = Link::new(
        vec![
            ReceiveEvent::Frame(test_support::captured(
                frame.clone(),
                Some(test_support::identity()?),
                u32::try_from(frame.len())?,
            )?),
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    let options = Dot1xProbeArgs {
        scope: InterfaceSessionArgs {
            interface: l2_active_linux::InterfaceSelector::new("veth0")?,
            session: SessionArgs {
                helper: None,
                timeout_ms: 20,
                max_received_packets: 32,
                max_received_bytes: 65_536,
            },
        },
        allow_eapol_start: true,
        dedicated_interface: true,
    };
    let mut output = Vec::new();
    let outcome = crate::mka_output::write(
        &options,
        None,
        &probe,
        &report,
        None,
        OutputFormat::Json,
        &mut output,
    )?;
    assert_eq!(outcome, ActiveOutcome::Completed);
    let text = String::from_utf8(output)?;
    let value: serde_json::Value = serde_json::from_str(&text)?;
    assert_eq!(
        value.get("status").and_then(serde_json::Value::as_str),
        Some("observed")
    );
    let posture = value
        .get("postures")
        .and_then(serde_json::Value::as_array)
        .and_then(|postures| postures.first())
        .ok_or("missing MKA posture")?;
    assert_eq!(
        posture
            .get("source_mac")
            .and_then(serde_json::Value::as_str),
        Some("02:00:00:00:00:02")
    );
    assert_eq!(
        posture
            .get("cryptographically_verified")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert_eq!(
        value
            .get("authenticated")
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert!(!text.contains("PRIVATE-KEY-DATA"));
    assert!(!text.contains("505249564154452d4b45592d44415441"));
    assert!(!text.contains("frame_hex"));
    Ok(())
}

fn mka_frame(source: MacAddress) -> Vec<u8> {
    let mut body = [0_u8; 100];
    body[0..4].copy_from_slice(&[3, 5, 0xe0, 28]);
    body[4..10].copy_from_slice(&source.bytes());
    body[10..12].copy_from_slice(&7_u16.to_be_bytes());
    body[32..36].copy_from_slice(&[3, 0, 0, 8]);
    body[44..48].copy_from_slice(&[4, 0, 0, 36]);
    body[52..60].copy_from_slice(&[0, 0x80, 0xc2, 0, 1, 0, 0, 1]);
    body[84..100].copy_from_slice(b"PRIVATE-KEY-DATA");
    let mut frame = Vec::with_capacity(118);
    frame.extend_from_slice(&[1, 0x80, 0xc2, 0, 0, 3]);
    frame.extend_from_slice(&source.bytes());
    frame.extend_from_slice(&0x888e_u16.to_be_bytes());
    frame.extend_from_slice(&[3, 5]);
    frame.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    frame.extend_from_slice(&body);
    frame
}
