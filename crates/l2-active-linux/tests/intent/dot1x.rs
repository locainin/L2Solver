use super::{Intent, IntentKind, ListenKind, test_fixture};
use l2_active::{
    Limits,
    dot1x::{Dot1xProbe, Dot1xRelayProbe, RelayDestination},
};
use l2_core::MacAddress;
use std::{error::Error, io, time::Duration};

#[test]
fn relay_intents_are_typed_single_send_and_receive_only() -> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 10, 4_096)?;
    let local = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let ingress = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let probe = Dot1xRelayProbe::from_eap(
        ingress,
        local,
        RelayDestination::PaeGroup,
        2,
        &[1, 7, 0, 5, 1],
        limits,
    )?;
    let transmit = Intent::dot1x_relay_on(&probe, local)?;
    assert_eq!(transmit.tag(), 29);
    assert_eq!(transmit.max_sends(), 1);
    assert_eq!(transmit.expected_frame(0), Some(probe.frame()));
    assert_eq!(transmit.expected_frame(1), None);
    assert!(matches!(transmit.kind(), IntentKind::Dot1xRelay { .. }));
    transmit.validate(&test_fixture::ethernet(0x1001)?)?;

    let listen = Intent::listen(local, limits, ListenKind::Dot1xRelay);
    assert_eq!(listen.tag(), 28);
    assert!(matches!(
        listen.kind(),
        super::IntentKind::Listen(ListenKind::Dot1xRelay)
    ));
    assert_eq!(listen.expected_frame(0), None);
    listen.validate(&test_fixture::ethernet(0x1001)?)?;
    Ok(())
}

#[test]
fn transparent_relay_pins_interface_admission_but_preserves_peer_source()
-> Result<(), Box<dyn Error>> {
    let limits = Limits::new(Duration::from_secs(1), 10, 4_096)?;
    let local = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let peer = MacAddress::new([2, 0, 0, 0, 0, 2])?;
    let destination = RelayDestination::PaeGroup;
    let probe =
        Dot1xRelayProbe::from_eap_transparent(peer, destination, 2, &[1, 7, 0, 5, 1], limits)?;
    let intent = Intent::dot1x_relay_on(&probe, local)?;
    assert_eq!(intent.source_mac(), local);
    assert_eq!(intent.frame().get(6..12), Some(peer.bytes().as_slice()));
    assert!(matches!(
        intent.kind(),
        IntentKind::Dot1xRelay {
            transparent: true,
            ..
        }
    ));
    intent.validate(&test_fixture::ethernet(0x1001)?)?;
    Ok(())
}

#[test]
fn transparent_relay_rejects_a_peer_identity_equal_to_the_interface() -> Result<(), Box<dyn Error>>
{
    let local = MacAddress::new([2, 0, 0, 0, 0, 1])?;
    let probe = Dot1xRelayProbe::from_eap_transparent(
        local,
        RelayDestination::PaeGroup,
        2,
        &[1, 7, 0, 5, 1],
        Limits::new(Duration::from_secs(1), 10, 4_096)?,
    )?;
    let intent = Intent::dot1x_relay_on(&probe, local)?;
    assert_eq!(
        intent
            .validate(&test_fixture::ethernet(0x1001)?)
            .err()
            .map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    Ok(())
}

fn intent() -> Result<Intent, Box<dyn Error>> {
    let probe = Dot1xProbe::new(
        MacAddress::new([2, 0, 0, 0, 0, 1])?,
        Limits::new(Duration::from_secs(1), 10, 4_096)?,
    )?;
    Ok(Intent::dot1x(&probe)?)
}

#[test]
fn start_admission_accepts_the_selected_mac_without_any_ip_assignment() -> Result<(), Box<dyn Error>>
{
    let info = test_fixture::ethernet(0x1001)?;
    assert_eq!(info.ipv4_assignments(), []);
    intent()?.validate(&info)?;
    Ok(())
}

#[test]
fn start_admission_rejects_a_different_mac_or_down_interface() -> Result<(), Box<dyn Error>> {
    let mut info = test_fixture::ethernet(0x1001)?;
    let intent = intent()?;
    info.mac = [2, 0, 0, 0, 0, 2];
    assert_eq!(
        intent.validate(&info).err().map(|error| error.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    info.mac = [2, 0, 0, 0, 0, 1];
    info.flags = 0;
    assert_eq!(
        intent.validate(&info).err().map(|error| error.kind()),
        Some(io::ErrorKind::NotConnected)
    );
    Ok(())
}

#[test]
fn start_admission_requires_ethernet_and_a_sufficient_payload_mtu() -> Result<(), Box<dyn Error>> {
    let mut info = test_fixture::ethernet(0x1001)?;
    let intent = intent()?;
    info.hardware_type = 772;
    assert_eq!(
        intent.validate(&info).err().map(|error| error.kind()),
        Some(io::ErrorKind::Unsupported)
    );
    info.hardware_type = 1;
    info.mtu = 45;
    assert_eq!(
        intent.validate(&info).err().map(|error| error.kind()),
        Some(io::ErrorKind::Unsupported)
    );
    info.mtu = 46;
    intent.validate(&info)?;
    Ok(())
}

#[test]
fn start_admission_requires_multicast_capability() -> Result<(), Box<dyn Error>> {
    let mut info = test_fixture::ethernet(0x1001)?;
    info.flags = 1;
    let error = intent()?
        .validate(&info)
        .err()
        .ok_or("an interface without multicast must be rejected")?;
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    Ok(())
}
