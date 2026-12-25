use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{Limits, ReceiveEvent, pppoe::PppoeDiscoveryProbe};
use l2_core::MacAddress;

use crate::{
    ActiveOutcome, InterfaceSessionArgs, OutputFormat, PppoeDiscoverArgs, SessionArgs,
    test_support::{self, Link},
};

const HOST_UNIQUE: [u8; 16] = [0x5a; 16];

#[test]
fn json_reports_correlated_offer_without_disclosing_cookie_or_relay_token()
-> Result<(), Box<dyn Error>> {
    let source = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let access_concentrator = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let expected = MacAddress::new([2, 0, 0, 0, 0, 9])?;
    let limits = Limits::new(Duration::from_millis(20), 32, 65_536)?;
    let probe = PppoeDiscoveryProbe::new(
        source,
        b"managed-service",
        HOST_UNIQUE,
        Some(vec![expected]),
        limits,
    )?;
    let offer = pado(source, access_concentrator)?;
    let mut link = Link::new(
        vec![
            ReceiveEvent::Frame(test_support::captured(
                offer.clone(),
                Some(test_support::identity()?),
                u32::try_from(offer.len())?,
            )?),
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    let options = PppoeDiscoverArgs {
        scope: InterfaceSessionArgs {
            interface: l2_active_linux::InterfaceSelector::new("veth0")?,
            session: SessionArgs {
                helper: None,
                timeout_ms: 20,
                max_received_packets: 32,
                max_received_bytes: 65_536,
            },
        },
        service_name: Some("managed-service".to_owned()),
        expected_access_concentrator: vec![expected],
    };
    let mut output = Vec::new();
    let outcome = crate::pppoe_output::write(
        &options,
        None,
        &probe,
        &report,
        None,
        OutputFormat::Json,
        &mut output,
    )?;
    assert_eq!(outcome, ActiveOutcome::Findings);
    let text = String::from_utf8(output)?;
    let value: serde_json::Value = serde_json::from_str(&text)?;
    assert_eq!(
        value.pointer("/offers/0/ac_cookie_bytes"),
        Some(&serde_json::json!(4))
    );
    assert_eq!(
        value.pointer("/offers/0/relay_session_id_bytes"),
        Some(&serde_json::json!(4))
    );
    assert_eq!(
        value.pointer("/offers/0/matches_expected"),
        Some(&serde_json::Value::Bool(false))
    );
    assert!(!text.contains("01020304"));
    assert!(!text.contains("05060708"));
    assert!(!text.contains("frame_hex"));
    Ok(())
}

fn pado(source: MacAddress, access_concentrator: MacAddress) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut tags = Vec::new();
    push_tag(&mut tags, 0x0101, b"managed-service")?;
    push_tag(&mut tags, 0x0102, b"ac-east")?;
    push_tag(&mut tags, 0x0103, &HOST_UNIQUE)?;
    push_tag(&mut tags, 0x0104, &[1, 2, 3, 4])?;
    push_tag(&mut tags, 0x0110, &[5, 6, 7, 8])?;
    let mut frame = Vec::new();
    frame.extend_from_slice(&source.bytes());
    frame.extend_from_slice(&access_concentrator.bytes());
    frame.extend_from_slice(&0x8863_u16.to_be_bytes());
    frame.extend_from_slice(&[0x11, 0x07, 0, 0]);
    frame.extend_from_slice(&u16::try_from(tags.len())?.to_be_bytes());
    frame.extend_from_slice(&tags);
    frame.resize(frame.len().max(60), 0);
    Ok(frame)
}

fn push_tag(output: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<(), Box<dyn Error>> {
    output.extend_from_slice(&kind.to_be_bytes());
    output.extend_from_slice(&u16::try_from(value.len())?.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}
