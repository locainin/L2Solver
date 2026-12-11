use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddrV4},
};

use l2_onpath::{
    AgentId, CheckKind, ControlledEndpoint, InterfaceBindingRequest, MacAddress, NeighborBinding,
    RunId, Stimulus,
    neighbor::arp::{ArpScope, ValidatedArpAnnouncement},
};

use super::{garp, parse_udp};

const SOURCE_MAC: [u8; 6] = [0x02, 0x80, 0x90, 0xa0, 0xb0, 0xc0];
const DESTINATION_MAC: [u8; 6] = [0x02, 0xff, 0xee, 0xdd, 0xcc, 0xbb];
const SOURCE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 129, 222, 254), 0xfedc);
const DESTINATION: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 130, 241, 253), 0x8123);
const PAYLOAD: &[u8] = b"udp";

fn endpoint(id: u8) -> Result<ControlledEndpoint, Box<dyn Error>> {
    let binding = NeighborBinding::new(
        AgentId::new([id; 16])?,
        Ipv4Addr::new(192, 0, 2, id).into(),
        MacAddress::new([0x02, 0, 0, 0, 0, id])?,
    )?;
    Ok(ControlledEndpoint::new(
        binding,
        InterfaceBindingRequest::new(1, 1, u32::from(id), 1)?,
    ))
}

fn scope() -> Result<(RunId, ArpScope), Box<dyn Error>> {
    let sender = endpoint(3)?;
    let observer = endpoint(1)?;
    let subject = endpoint(2)?;
    let stimulus = Stimulus::new(7, CheckKind::ArpSpoofSusceptibility, sender.id(), 17)?;
    Ok((
        RunId::from_recorded([0x31; 16])?,
        ArpScope::new(stimulus, sender, observer, subject)?,
    ))
}

fn udp_frame() -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&DESTINATION_MAC);
    frame.extend_from_slice(&SOURCE_MAC);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&[
        0x45, 0, 0, 31, 0x12, 0x34, 0, 0, 64, 17, 0, 0, 198, 129, 222, 254, 203, 130, 241, 253,
    ]);
    frame.extend_from_slice(&[0xfe, 0xdc, 0x81, 0x23, 0, 11, 0, 0]);
    frame.extend_from_slice(PAYLOAD);
    frame
}

fn replace(frame: &mut [u8], offset: usize, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    frame
        .get_mut(offset..offset + bytes.len())
        .ok_or("fixture offset out of bounds")?
        .copy_from_slice(bytes);
    Ok(())
}

fn udp_options_frame() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut frame = udp_frame();
    replace(&mut frame, 14, &[0x46])?;
    replace(&mut frame, 16, &[0, 35])?;
    frame.splice(34..34, [1, 1, 1, 0]);
    replace(&mut frame, 20, &[0x40, 0])?;
    Ok(frame)
}

#[test]
fn golden_garp() -> Result<(), Box<dyn Error>> {
    let (run, scope) = scope()?;
    let (frame, proof) = garp(run, scope)?;
    let expected = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 3, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4,
        0, 1, 0x02, 0, 0, 0, 0, 3, 192, 0, 2, 2, 0, 0, 0, 0, 0, 0, 192, 0, 2, 2, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(frame, expected);
    assert_eq!(
        proof,
        ValidatedArpAnnouncement::from_frame(run, scope, &expected)?
    );
    Ok(())
}

#[test]
fn garp_semantics() -> Result<(), Box<dyn Error>> {
    let (run, scope) = scope()?;
    let (frame, _) = garp(run, scope)?;
    // Change each protected Ethernet and ARP field independently
    for (offset, value) in [
        (0, 0),
        (6, 0x04),
        (12, 0x81),
        (13, 0),
        (15, 2),
        (16, 0x86),
        (18, 7),
        (19, 16),
        (21, 2),
        (22, 0x04),
        (28, 198),
        (32, 1),
        (38, 198),
    ] {
        let mut changed = frame;
        replace(&mut changed, offset, &[value])?;
        assert!(
            ValidatedArpAnnouncement::from_frame(run, scope, &changed).is_err(),
            "accepted changed byte at {offset}"
        );
    }
    Ok(())
}

#[test]
fn garp_control() -> Result<(), Box<dyn Error>> {
    let (run, conflict) = scope()?;
    let sender = conflict.subject();
    let stimulus = Stimulus::new(8, CheckKind::ArpSpoofSusceptibility, sender.id(), 18)?;
    let scope = ArpScope::new(stimulus, sender, conflict.observer(), sender)?;
    let (frame, proof) = garp(run, scope)?;
    assert_eq!(
        frame.get(6..12),
        Some(sender.binding().mac().as_bytes().as_slice())
    );
    assert_eq!(
        frame.get(22..28),
        Some(sender.binding().mac().as_bytes().as_slice())
    );
    assert_eq!(frame.get(28..32), Some([192, 0, 2, 2].as_slice()));
    assert_eq!(frame.get(38..42), Some([192, 0, 2, 2].as_slice()));
    assert_eq!(proof.scope(), scope);
    Ok(())
}

#[test]
fn udp_padding() -> Result<(), Box<dyn Error>> {
    let mut frame = udp_frame();
    frame.resize(60, 0xaa);
    let packet = parse_udp(&frame).ok_or("valid UDP frame rejected")?;
    assert_eq!(packet.source_mac, SOURCE_MAC);
    assert_eq!(packet.destination_mac, DESTINATION_MAC);
    assert_eq!(packet.source, SOURCE);
    assert_eq!(packet.destination, DESTINATION);
    assert_eq!(packet.payload, PAYLOAD);
    Ok(())
}

#[test]
fn udp_options() -> Result<(), Box<dyn Error>> {
    let frame = udp_options_frame()?;
    let packet = parse_udp(&frame).ok_or("valid options rejected")?;
    assert_eq!(packet.source, SOURCE);
    assert_eq!(packet.destination, DESTINATION);
    assert_eq!(packet.payload, PAYLOAD);
    Ok(())
}

#[test]
fn udp_truncation() -> Result<(), Box<dyn Error>> {
    for mut frame in [udp_frame(), udp_options_frame()?] {
        let full_len = frame.len();
        frame.resize(60, 0xaa);
        for end in 0..full_len {
            assert!(
                frame.get(..end).and_then(parse_udp).is_none(),
                "accepted truncation at {end} of {full_len}"
            );
        }
        for end in full_len..=frame.len() {
            assert!(
                frame.get(..end).and_then(parse_udp).is_some(),
                "rejected complete frame at {end} of {full_len}"
            );
        }
    }
    Ok(())
}

#[test]
fn udp_empty() -> Result<(), Box<dyn Error>> {
    let mut frame = udp_frame();
    frame.truncate(42);
    replace(&mut frame, 16, &[0, 28])?;
    replace(&mut frame, 38, &[0, 8])?;
    let packet = parse_udp(&frame).ok_or("empty UDP payload rejected")?;
    assert_eq!(packet.payload, b"");
    Ok(())
}

#[test]
fn udp_headers() -> Result<(), Box<dyn Error>> {
    for (offset, value) in [
        (12, 0x81), // Tagged Ethernet
        (13, 0x06), // ARP rather than IPv4
        (14, 0x65), // IPv6 version
        (14, 0x44), // IPv4 header shorter than five words
        (14, 0x46), // Declared IPv4 header leaves no complete UDP header
        (14, 0x4f), // Header extends beyond the captured IPv4 packet
        (20, 0x80), // Reserved flag
        (20, 0x20), // More fragments
        (20, 0x01), // High fragment-offset bits
        (21, 0x01), // Low fragment-offset bits
        (23, 6),    // TCP
    ] {
        let mut frame = udp_frame();
        replace(&mut frame, offset, &[value])?;
        assert!(parse_udp(&frame).is_none(), "accepted byte at {offset}");
    }
    Ok(())
}

#[test]
fn udp_lengths() -> Result<(), Box<dyn Error>> {
    for length in [0_u16, 19, 20, 27, 30, 32, u16::MAX] {
        let mut frame = udp_frame();
        frame.resize(60, 0xaa);
        replace(&mut frame, 16, &length.to_be_bytes())?;
        assert!(parse_udp(&frame).is_none(), "accepted IPv4 length {length}");
    }
    for length in [0_u16, 7, 8, 10, 12, u16::MAX] {
        let mut frame = udp_frame();
        replace(&mut frame, 38, &length.to_be_bytes())?;
        assert!(parse_udp(&frame).is_none(), "accepted UDP length {length}");
    }
    Ok(())
}

#[test]
fn udp_ip_header_exceeds_total() -> Result<(), Box<dyn Error>> {
    let mut frame = udp_frame();
    frame.resize(74, 0);
    replace(&mut frame, 14, &[0x4f])?;
    for total in [20_u16, 31, 59, 60] {
        replace(&mut frame, 16, &total.to_be_bytes())?;
        assert!(parse_udp(&frame).is_none(), "accepted IPv4 length {total}");
    }
    Ok(())
}

#[test]
fn udp_checksums_unchecked() -> Result<(), Box<dyn Error>> {
    let mut frame = udp_frame();
    for (ip, udp) in [([0, 0], [0, 0]), ([0xff, 0xff], [0x12, 0x34])] {
        replace(&mut frame, 24, &ip)?;
        replace(&mut frame, 40, &udp)?;
        let packet = parse_udp(&frame).ok_or("structural decoder rejected checksum bytes")?;
        assert_eq!(packet.payload, PAYLOAD);
    }
    Ok(())
}

#[test]
fn udp_mac_changes() -> Result<(), Box<dyn Error>> {
    let mut frame = udp_frame();
    replace(&mut frame, 0, &[0x04])?;
    replace(&mut frame, 6, &[0x06])?;
    let packet = parse_udp(&frame).ok_or("structurally valid frame rejected")?;
    assert_ne!(packet.source_mac, SOURCE_MAC);
    assert_ne!(packet.destination_mac, DESTINATION_MAC);
    Ok(())
}
