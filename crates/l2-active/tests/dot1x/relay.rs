use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    dot1x::{
        Dot1xRelayFrame, Dot1xRelayMonitor, Dot1xRelayProbe, RelayDestination, RelayError,
        RelayExpectation,
    },
};
use l2_codecs::dot1x::{EAPOL_ETHERTYPE, EAPOL_PACKET_EAP, decode_eapol};
use l2_core::FrameField;
use l2_onpath::MacAddress;

use crate::fixture::{AUTHENTICATOR, CLIENT, REQUEST, START};
use crate::support::Link;

#[test]
fn relay_rewrites_only_ethernet_identities_and_preserves_eap() -> Result<(), Box<dyn Error>> {
    let egress = MacAddress::new([2, 0, 0, 0, 0, 9])?;
    let target = MacAddress::new([2, 0, 0, 0, 0, 10])?;
    let relay = Dot1xRelayFrame::from_captured(REQUEST, egress, RelayDestination::Unicast(target))?;
    assert_eq!(relay.ingress_source().bytes(), AUTHENTICATOR);
    assert_eq!(relay.egress_source(), egress);
    assert_eq!(relay.destination(), RelayDestination::Unicast(target));
    assert_eq!(relay.version(), 2);
    assert_eq!(relay.eap_code(), 1);
    assert_eq!(relay.identifier(), 0x29);
    assert_eq!(relay.eap_type(), Some(1));

    let original = l2_core::decode(REQUEST)?;
    let encoded = l2_core::decode(relay.frame())?;
    assert_eq!(encoded.source, egress.bytes());
    assert_eq!(encoded.destination, target.bytes());
    assert_eq!(encoded.field, FrameField::EtherType(EAPOL_ETHERTYPE));
    assert_eq!(
        decode_eapol(encoded.payload)?.body,
        decode_eapol(original.payload)?.body
    );
    Ok(())
}

#[test]
fn transparent_relay_preserves_peer_source_on_opposite_link() -> Result<(), Box<dyn Error>> {
    let target = MacAddress::new([2, 0, 0, 0, 0, 10])?;
    let relay =
        Dot1xRelayFrame::from_captured_transparent(REQUEST, RelayDestination::Unicast(target))?;
    let encoded = l2_core::decode(relay.frame())?;
    assert!(relay.is_transparent());
    assert_eq!(relay.ingress_source().bytes(), AUTHENTICATOR);
    assert_eq!(relay.egress_source().bytes(), AUTHENTICATOR);
    assert_eq!(encoded.source, AUTHENTICATOR);
    assert_eq!(encoded.destination, target.bytes());

    let typed = Dot1xRelayProbe::from_eap_transparent(
        relay.ingress_source(),
        relay.destination(),
        relay.version(),
        relay.eap(),
        Limits::new(Duration::from_millis(20), 2, 512)?,
    )?;
    assert_eq!(typed.frame(), relay.frame());
    Ok(())
}

#[test]
fn transparent_monitor_rejects_its_own_interface_source() -> Result<(), Box<dyn Error>> {
    let local = MacAddress::new(CLIENT)?;
    let limits = Limits::new(Duration::from_millis(20), 3, 1_024)?;
    let local_frame = Dot1xRelayFrame::from_eap(
        MacAddress::new(AUTHENTICATOR)?,
        local,
        RelayDestination::PaeGroup,
        2,
        &[1, 0x29, 0, 5, 1],
    )?;
    let own = crate::support::captured(
        local_frame.frame().to_vec(),
        Some(crate::support::identity()?),
        u32::try_from(local_frame.frame().len())?,
    )?;
    let peer = crate::support::captured(
        REQUEST.to_vec(),
        Some(crate::support::identity()?),
        u32::try_from(REQUEST.len())?,
    )?;
    let monitor = Dot1xRelayMonitor::transparent(local, RelayDestination::PaeGroup, limits)
        .with_expectation(RelayExpectation::Authenticator {
            source: None,
            terminal_identifier: None,
        });
    let mut link = Link::new(
        vec![ReceiveEvent::Frame(own), ReceiveEvent::Frame(peer)],
        Some(0),
    )?;
    let report = monitor.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.rejected_frames(), 1);
    assert_eq!(
        report
            .relay()
            .ok_or("missing peer request")?
            .ingress_source()
            .bytes(),
        AUTHENTICATOR
    );
    Ok(())
}

#[test]
fn typed_helper_reconstruction_matches_capture_and_sends_once() -> Result<(), Box<dyn Error>> {
    let ingress = MacAddress::new(AUTHENTICATOR)?;
    let egress = MacAddress::new(CLIENT)?;
    let destination = RelayDestination::PaeGroup;
    let captured = Dot1xRelayProbe::from_captured(
        REQUEST,
        egress,
        destination,
        Limits::new(Duration::from_millis(20), 2, 512)?,
    )?;
    let typed = Dot1xRelayProbe::from_eap(
        ingress,
        egress,
        destination,
        captured.relay().version(),
        captured.relay().eap(),
        captured.limits(),
    )?;
    assert_eq!(typed.frame(), captured.frame());

    let mut link = Link::new(Vec::new(), Some(0))?;
    let summary = typed.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(summary.sent_packets(), 1);
    assert_eq!(link.sent, vec![typed.frame().to_vec()]);
    Ok(())
}

#[test]
fn monitor_retains_one_real_eap_frame_for_the_opposite_link() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(20), 2, 512)?;
    let egress = MacAddress::new(CLIENT)?;
    let monitor = Dot1xRelayMonitor::new(egress, RelayDestination::PaeGroup, limits);
    let captured = crate::support::captured(
        REQUEST.to_vec(),
        Some(crate::support::identity()?),
        u32::try_from(REQUEST.len())?,
    )?;
    let mut link = Link::new(vec![ReceiveEvent::Frame(captured)], Some(0))?;
    let report = monitor.run(&mut link, &AtomicBool::new(false))?;
    let relay = report.relay().ok_or("valid EAP frame was not retained")?;
    assert_eq!(relay.ingress_source().bytes(), AUTHENTICATOR);
    assert_eq!(relay.egress_source(), egress);
    assert_eq!(relay.eap_code(), 1);
    assert_eq!(report.rejected_frames(), 0);
    Ok(())
}

#[test]
fn monitor_rejects_unpinned_or_wrong_phase_frames_and_keeps_listening() -> Result<(), Box<dyn Error>>
{
    let limits = Limits::new(Duration::from_millis(20), 3, 1_024)?;
    let auth_local = MacAddress::new([2, 0, 0, 0, 0, 9])?;
    let supplicant = MacAddress::new(CLIENT)?;
    let mut response = REQUEST.to_vec();
    response
        .get_mut(6..12)
        .ok_or("missing Ethernet source")?
        .copy_from_slice(&CLIENT);
    *response.get_mut(18).ok_or("missing EAP code")? = 2;

    let wrong_source = crate::support::captured(
        REQUEST.to_vec(),
        Some(crate::support::identity()?),
        u32::try_from(REQUEST.len())?,
    )?;
    let valid = crate::support::captured(
        response,
        Some(crate::support::identity()?),
        u32::try_from(REQUEST.len())?,
    )?;
    let monitor = Dot1xRelayMonitor::new(
        auth_local,
        RelayDestination::Unicast(MacAddress::new(AUTHENTICATOR)?),
        limits,
    )
    .with_expectation(RelayExpectation::Supplicant {
        source: Some(supplicant),
        request_identifier: 0x29,
    });
    let mut link = Link::new(
        vec![
            ReceiveEvent::Frame(wrong_source),
            ReceiveEvent::Frame(valid),
        ],
        Some(0),
    )?;
    let report = monitor.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.rejected_frames(), 1);
    assert_eq!(
        report
            .relay()
            .ok_or("missing correlated response")?
            .ingress_source(),
        supplicant
    );
    Ok(())
}

#[test]
fn terminal_claim_requires_the_preceding_response_identifier() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_millis(20), 3, 1_024)?;
    let auth = MacAddress::new(AUTHENTICATOR)?;
    let local = MacAddress::new([2, 0, 0, 0, 0, 9])?;
    let destination = RelayDestination::Unicast(MacAddress::new(CLIENT)?);
    let wrong = Dot1xRelayFrame::from_eap(local, auth, destination, 2, &[3, 0x2a, 0, 4])?;
    let correlated = Dot1xRelayFrame::from_eap(local, auth, destination, 2, &[3, 0x29, 0, 4])?;
    let wrong = crate::support::captured(
        wrong.frame().to_vec(),
        Some(crate::support::identity()?),
        u32::try_from(wrong.frame().len())?,
    )?;
    let correlated = crate::support::captured(
        correlated.frame().to_vec(),
        Some(crate::support::identity()?),
        u32::try_from(correlated.frame().len())?,
    )?;
    let monitor = Dot1xRelayMonitor::new(local, destination, limits).with_expectation(
        RelayExpectation::Authenticator {
            source: Some(auth),
            terminal_identifier: Some(0x29),
        },
    );
    let mut link = Link::new(
        vec![ReceiveEvent::Frame(wrong), ReceiveEvent::Frame(correlated)],
        Some(0),
    )?;
    let report = monitor.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.rejected_frames(), 1);
    assert_eq!(report.relay().ok_or("missing terminal")?.identifier(), 0x29);
    Ok(())
}

#[test]
fn relay_supports_pae_group_but_rejects_non_eap_control() -> Result<(), Box<dyn Error>> {
    let egress = MacAddress::new(CLIENT)?;
    let relay = Dot1xRelayFrame::from_captured(REQUEST, egress, RelayDestination::PaeGroup)?;
    assert_eq!(
        l2_core::decode(relay.frame())?.destination,
        [1, 0x80, 0xc2, 0, 0, 3]
    );
    assert_eq!(
        Dot1xRelayFrame::from_captured(START, egress, RelayDestination::PaeGroup),
        Err(RelayError::UnsupportedPacketType(1))
    );
    Ok(())
}

#[test]
fn relay_rejects_inconsistent_eap_length() -> Result<(), Box<dyn Error>> {
    let mut invalid = REQUEST.to_vec();
    // EAP length lies after Ethernet (14), EAPOL (4), code and identifier
    *invalid.get_mut(20).ok_or("missing EAP length")? = 0;
    *invalid.get_mut(21).ok_or("missing EAP length")? = 4;
    let error = Dot1xRelayFrame::from_captured(
        &invalid,
        MacAddress::new(CLIENT)?,
        RelayDestination::PaeGroup,
    )
    .err()
    .ok_or("invalid EAP length was admitted")?;
    assert_eq!(error, RelayError::InvalidEap);

    let original = l2_core::decode(REQUEST)?;
    assert_eq!(
        decode_eapol(original.payload)?.header.packet_type,
        EAPOL_PACKET_EAP
    );
    Ok(())
}

#[test]
fn typed_relay_rejects_a_destination_that_feeds_back_to_ingress() -> Result<(), Box<dyn Error>> {
    let ingress = MacAddress::new(AUTHENTICATOR)?;
    let egress = MacAddress::new(CLIENT)?;
    assert_eq!(
        Dot1xRelayFrame::from_eap(
            ingress,
            egress,
            RelayDestination::Unicast(ingress),
            2,
            &[1, 7, 0, 5, 1],
        ),
        Err(RelayError::Loop)
    );
    Ok(())
}
