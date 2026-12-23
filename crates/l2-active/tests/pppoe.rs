//! Wire and session regressions for bounded `PPPoE` Access Concentrator discovery

#[path = "support/mod.rs"]
mod support;

use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    pppoe::{
        MAX_EXPECTED_ACCESS_CONCENTRATORS, MAX_SERVICE_NAME_LEN, PppoeDiscoveryPlanError,
        PppoeDiscoveryProbe, PppoeDiscoveryStatus,
    },
};
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

const HOST_UNIQ: [u8; 16] = [0x5a; 16];

fn source() -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([0x02, 0, 0, 0, 0, 1])?)
}

fn access_concentrator() -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([0x02, 0, 0, 0, 0, 2])?)
}

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_millis(50), 32, 65_536)?)
}

fn probe(expected: Option<Vec<MacAddress>>) -> Result<PppoeDiscoveryProbe, Box<dyn Error>> {
    Ok(PppoeDiscoveryProbe::new(
        source()?,
        b"managed-service",
        HOST_UNIQ,
        expected,
        limits()?,
    )?)
}

#[test]
fn padi_encodes_exact_service_and_host_unique() -> Result<(), Box<dyn Error>> {
    let probe = probe(None)?;
    let ethernet = l2_core::decode(probe.frame())?;
    assert_eq!(ethernet.destination, [0xff; 6]);
    assert_eq!(ethernet.source, source()?.bytes());
    assert_eq!(ethernet.field, FrameField::EtherType(0x8863));

    let payload = ethernet.payload;
    assert_eq!(payload.get(..6), Some([0x11, 0x09, 0, 0, 0, 39].as_slice()));
    assert_eq!(payload.get(6..10), Some([0x01, 0x01, 0, 15].as_slice()));
    assert_eq!(payload.get(10..25), Some(b"managed-service".as_slice()));
    assert_eq!(payload.get(25..29), Some([0x01, 0x03, 0, 16].as_slice()));
    assert_eq!(payload.get(29..45), Some(HOST_UNIQ.as_slice()));
    assert!(
        payload
            .get(45..)
            .ok_or("missing padding")?
            .iter()
            .all(|byte| *byte == 0)
    );
    Ok(())
}

#[test]
fn padi_scope_is_bounded() -> Result<(), Box<dyn Error>> {
    assert!(matches!(
        PppoeDiscoveryProbe::new(source()?, b"", [0; 16], None, limits()?),
        Err(PppoeDiscoveryPlanError::ZeroHostUnique)
    ));
    assert!(matches!(
        PppoeDiscoveryProbe::new(
            source()?,
            &[b'x'; MAX_SERVICE_NAME_LEN + 1],
            HOST_UNIQ,
            None,
            limits()?
        ),
        Err(PppoeDiscoveryPlanError::ServiceNameTooLong)
    ));
    assert!(matches!(
        PppoeDiscoveryProbe::new(
            source()?,
            b"",
            HOST_UNIQ,
            Some(vec![
                access_concentrator()?;
                MAX_EXPECTED_ACCESS_CONCENTRATORS + 1
            ]),
            limits()?
        ),
        Err(PppoeDiscoveryPlanError::TooManyExpectedAccessConcentrators)
    ));
    Ok(())
}

#[test]
fn pado_requires_host_unique_and_reports_unexpected_access_concentrator()
-> Result<(), Box<dyn Error>> {
    let allowed = MacAddress::new([0x02, 0, 0, 0, 0, 9])?;
    let probe = probe(Some(vec![allowed]))?;
    let wrong = pado([0x33; 16], true, 0)?;
    let matching = pado(HOST_UNIQ, true, 0)?;
    let mut link = support::Link::new(
        vec![
            ReceiveEvent::Frame(support::captured(
                wrong.clone(),
                Some(support::identity()?),
                u32::try_from(wrong.len())?,
            )?),
            ReceiveEvent::Frame(support::captured(
                matching.clone(),
                Some(support::identity()?),
                u32::try_from(matching.len())?,
            )?),
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent, vec![probe.frame().to_vec()]);
    assert_eq!(
        report.status(),
        PppoeDiscoveryStatus::UnexpectedAccessConcentrator
    );
    assert_eq!(report.unmatched_packets(), 1);
    let pado = report
        .observations()
        .first()
        .ok_or("missing correlated PADO")?
        .advertisement();
    assert_eq!(pado.source_mac(), access_concentrator()?);
    assert_eq!(pado.ac_name(), b"ac-east");
    assert_eq!(pado.service_name(), b"managed-service");
    assert_eq!(pado.ac_cookie(), Some([1, 2, 3, 4].as_slice()));
    assert_eq!(pado.relay_session_id(), Some([5, 6, 7, 8].as_slice()));
    Ok(())
}

#[test]
fn pado_must_be_a_successful_discovery_offer() -> Result<(), Box<dyn Error>> {
    let probe = probe(None)?;
    for candidate in [
        pado(HOST_UNIQ, false, 0)?,
        pado(HOST_UNIQ, true, 7)?,
        pado(HOST_UNIQ, true, 0x0100)?,
    ] {
        let mut link = support::Link::new(
            vec![
                ReceiveEvent::Frame(support::captured(
                    candidate.clone(),
                    Some(support::identity()?),
                    u32::try_from(candidate.len())?,
                )?),
                ReceiveEvent::TimedOut,
            ],
            Some(0),
        )?;
        let report = probe.run(&mut link, &AtomicBool::new(false))?;
        assert_eq!(report.status(), PppoeDiscoveryStatus::NoOffer);
        assert_eq!(report.unmatched_packets(), 1);
    }
    Ok(())
}

#[test]
fn expected_access_concentrator_is_classified_separately_from_delivery()
-> Result<(), Box<dyn Error>> {
    let probe = probe(Some(vec![access_concentrator()?]))?;
    let matching = pado(HOST_UNIQ, true, 0)?;
    let mut link = support::Link::new(
        vec![
            ReceiveEvent::Frame(support::captured(
                matching.clone(),
                Some(support::identity()?),
                u32::try_from(matching.len())?,
            )?),
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;

    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), PppoeDiscoveryStatus::MatchedExpected);
    assert_eq!(report.summary().sent_packets(), 1);
    assert_eq!(report.observations().len(), 1);
    Ok(())
}

#[test]
fn pado_accepts_multiple_advertised_service_name_tags() -> Result<(), Box<dyn Error>> {
    let probe = probe(Some(vec![access_concentrator()?]))?;
    let mut tags = Vec::new();
    push_tag(&mut tags, 0x0101, b"alternate-service")?;
    push_tag(&mut tags, 0x0101, b"managed-service")?;
    push_tag(&mut tags, 0x0102, b"ac-east")?;
    push_tag(&mut tags, 0x0103, &HOST_UNIQ)?;
    let mut payload = vec![0x11, 0x07, 0, 0];
    payload.extend_from_slice(&u16::try_from(tags.len())?.to_be_bytes());
    payload.extend_from_slice(&tags);
    let ethernet = EthernetFrame {
        destination: source()?.bytes(),
        source: access_concentrator()?.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(0x8863),
        payload: &payload,
        padding: &[],
    };
    let mut wire = vec![0; 14 + payload.len()];
    l2_core::encode(&ethernet, &mut wire)?;
    let mut link = support::Link::new(
        vec![
            ReceiveEvent::Frame(support::captured(
                wire.clone(),
                Some(support::identity()?),
                u32::try_from(wire.len())?,
            )?),
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), PppoeDiscoveryStatus::MatchedExpected);
    assert_eq!(
        report
            .observations()
            .first()
            .ok_or("missing multi-service PADO")?
            .advertisement()
            .service_name(),
        b"managed-service"
    );
    Ok(())
}

fn pado(
    host_unique: [u8; 16],
    include_ac_name: bool,
    session: u16,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut tags = Vec::new();
    push_tag(&mut tags, 0x0101, b"managed-service")?;
    if include_ac_name {
        push_tag(&mut tags, 0x0102, b"ac-east")?;
    }
    push_tag(&mut tags, 0x0103, &host_unique)?;
    push_tag(&mut tags, 0x0104, &[1, 2, 3, 4])?;
    push_tag(&mut tags, 0x0110, &[5, 6, 7, 8])?;
    let mut payload = vec![0x11, 0x07];
    payload.extend_from_slice(&session.to_be_bytes());
    payload.extend_from_slice(&u16::try_from(tags.len())?.to_be_bytes());
    payload.extend_from_slice(&tags);
    let padding_len = 60_usize.saturating_sub(14 + payload.len());
    let padding = vec![0; padding_len];
    let ethernet = EthernetFrame {
        destination: source()?.bytes(),
        source: access_concentrator()?.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(0x8863),
        payload: &payload,
        padding: &padding,
    };
    let mut frame = vec![0; 14 + payload.len() + padding.len()];
    l2_core::encode(&ethernet, &mut frame)?;
    Ok(frame)
}

fn push_tag(output: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<(), Box<dyn Error>> {
    output.extend_from_slice(&kind.to_be_bytes());
    output.extend_from_slice(&u16::try_from(value.len())?.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

fn encode_pado_tags(tags: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut payload = vec![0x11, 0x07, 0, 0];
    payload.extend_from_slice(&u16::try_from(tags.len())?.to_be_bytes());
    payload.extend_from_slice(tags);
    let ethernet = EthernetFrame {
        destination: source()?.bytes(),
        source: access_concentrator()?.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(0x8863),
        payload: &payload,
        padding: &[],
    };
    let mut wire = vec![0; 14 + payload.len()];
    l2_core::encode(&ethernet, &mut wire)?;
    Ok(wire)
}

#[test]
fn pado_handles_end_of_list_unknown_tags_fallback_service_and_dedup() -> Result<(), Box<dyn Error>>
{
    let probe = probe(None)?;
    // Unknown vendor tag + two non-matching Service-Name tags (keeps first) + End-Of-List at end
    let mut tags = Vec::new();
    push_tag(&mut tags, 0x0105, &[0xde, 0xad])?;
    push_tag(&mut tags, 0x0101, b"first-alt")?;
    push_tag(&mut tags, 0x0101, b"second-alt")?;
    push_tag(&mut tags, 0x0102, b"ac-west")?;
    push_tag(&mut tags, 0x0103, &HOST_UNIQ)?;
    push_tag(&mut tags, 0x0000, &[])?;
    let valid = encode_pado_tags(&tags)?;
    let len = u32::try_from(valid.len())?;

    let mut link = support::Link::new(
        vec![
            ReceiveEvent::Frame(support::captured(
                valid.clone(),
                Some(support::identity()?),
                len,
            )?),
            // Exact duplicate is ignored without incrementing unmatched_packets
            ReceiveEvent::Frame(support::captured(valid, Some(support::identity()?), len)?),
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), PppoeDiscoveryStatus::Observed);
    assert_eq!(report.observations().len(), 1);
    assert_eq!(report.unmatched_packets(), 0);
    assert_eq!(
        report
            .observations()
            .first()
            .ok_or("missing offer")?
            .advertisement()
            .service_name(),
        b"first-alt"
    );
    Ok(())
}

#[test]
fn pado_rejects_malformed_duplicate_oversized_and_trailing_eol_tags() -> Result<(), Box<dyn Error>>
{
    let probe = probe(None)?;

    // 1. Non-empty End-Of-List tag
    let mut bad_eol = Vec::new();
    push_tag(&mut bad_eol, 0x0101, b"managed-service")?;
    push_tag(&mut bad_eol, 0x0102, b"ac")?;
    push_tag(&mut bad_eol, 0x0103, &HOST_UNIQ)?;
    push_tag(&mut bad_eol, 0x0000, &[1])?;

    // 2. Trailing tag after End-Of-List
    let mut trailing_eol = Vec::new();
    push_tag(&mut trailing_eol, 0x0101, b"managed-service")?;
    push_tag(&mut trailing_eol, 0x0102, b"ac")?;
    push_tag(&mut trailing_eol, 0x0103, &HOST_UNIQ)?;
    push_tag(&mut trailing_eol, 0x0000, &[])?;
    push_tag(&mut trailing_eol, 0x0105, &[1])?;

    // 3. Duplicate AC-Name tag
    let mut dup_ac = Vec::new();
    push_tag(&mut dup_ac, 0x0101, b"managed-service")?;
    push_tag(&mut dup_ac, 0x0102, b"ac1")?;
    push_tag(&mut dup_ac, 0x0102, b"ac2")?;
    push_tag(&mut dup_ac, 0x0103, &HOST_UNIQ)?;

    // 4. Empty AC-Name tag
    let mut empty_ac = Vec::new();
    push_tag(&mut empty_ac, 0x0101, b"managed-service")?;
    push_tag(&mut empty_ac, 0x0102, b"")?;
    push_tag(&mut empty_ac, 0x0103, &HOST_UNIQ)?;

    // 5. Duplicate Host-Uniq
    let mut dup_host = Vec::new();
    push_tag(&mut dup_host, 0x0101, b"managed-service")?;
    push_tag(&mut dup_host, 0x0102, b"ac")?;
    push_tag(&mut dup_host, 0x0103, &HOST_UNIQ)?;
    push_tag(&mut dup_host, 0x0103, &HOST_UNIQ)?;

    // 6. More than 32 tags (30 unknown + 3 required = 33)
    let mut too_many = Vec::new();
    push_tag(&mut too_many, 0x0101, b"managed-service")?;
    push_tag(&mut too_many, 0x0102, b"ac")?;
    push_tag(&mut too_many, 0x0103, &HOST_UNIQ)?;
    for _ in 0..30 {
        push_tag(&mut too_many, 0x0105, &[])?;
    }

    let mut events = Vec::new();
    for raw_tags in [bad_eol, trailing_eol, dup_ac, empty_ac, dup_host, too_many] {
        let frame = encode_pado_tags(&raw_tags)?;
        let len = u32::try_from(frame.len())?;
        events.push(ReceiveEvent::Frame(support::captured(
            frame,
            Some(support::identity()?),
            len,
        )?));
    }
    events.push(ReceiveEvent::TimedOut);

    let mut link = support::Link::new(events, Some(0))?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.status(), PppoeDiscoveryStatus::NoOffer);
    assert_eq!(report.unmatched_packets(), 6);

    for (error, needle) in [
        (PppoeDiscoveryPlanError::ZeroHostUnique, "nonzero"),
        (PppoeDiscoveryPlanError::ServiceNameTooLong, "Service-Name"),
        (
            PppoeDiscoveryPlanError::TooManyExpectedAccessConcentrators,
            "allowlist",
        ),
    ] {
        assert!(error.to_string().contains(needle));
        assert!(error.source().is_none());
    }
    Ok(())
}
