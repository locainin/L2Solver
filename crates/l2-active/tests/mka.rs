use std::{error::Error, sync::atomic::AtomicBool, time::Duration};

use l2_active::{
    Limits, ReceiveEvent,
    mka::{MkaMacsecCapability, MkaPostureProbe},
};
use l2_codecs::dot1x::{EAPOL_PACKET_MKA, EapolFrame, EapolHeader, encode_eapol};
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

#[path = "support/mod.rs"]
mod support;

fn mac(last: u8) -> Result<MacAddress, Box<dyn Error>> {
    Ok(MacAddress::new([2, 0, 0, 0, 0, last])?)
}
fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_millis(100), 32, 65_536)?)
}

fn mka_frame(source: MacAddress) -> Result<Vec<u8>, Box<dyn Error>> {
    // 32-byte Basic + 12-byte SAK Use (4+8) + 40-byte Extended Distributed SAK (4+36) + 16-byte ICV = 100 bytes
    let mut body = [0_u8; 100];
    body[0] = 3;
    body[1] = 5;
    body[2] = 0xe0;
    body[3] = 28;
    body[4..10].copy_from_slice(&source.bytes());
    body[10..12].copy_from_slice(&7_u16.to_be_bytes());
    body[32..36].copy_from_slice(&[3, 0, 0, 8]);
    body[44..48].copy_from_slice(&[4, 0, 0, 36]);
    body[52..60].copy_from_slice(&[0, 0x80, 0xc2, 0, 1, 0, 0, 1]);
    // bytes 84..100 are the unverified ICV
    encode_mka_ethernet(source, &body)
}

fn encode_mka_ethernet(source: MacAddress, body: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut eapol = vec![0_u8; body.len() + 4];
    encode_eapol(
        &EapolFrame {
            header: EapolHeader {
                version: 3,
                packet_type: EAPOL_PACKET_MKA,
                body_length: u16::try_from(body.len())?,
            },
            body,
        },
        &mut eapol,
    )?;
    let ethernet = EthernetFrame {
        destination: [1, 0x80, 0xc2, 0, 0, 3],
        source: source.bytes(),
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(0x888e),
        payload: &eapol,
        padding: &[],
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet)?];
    l2_core::encode(&ethernet, &mut frame)?;
    Ok(frame)
}

#[test]
fn start_trigger_collects_unverified_mka_posture() -> Result<(), Box<dyn Error>> {
    let probe = MkaPostureProbe::new(mac(1)?, limits()?)?;
    let peer = mka_frame(mac(2)?)?;
    let event = support::captured(
        peer.clone(),
        Some(support::identity()?),
        u32::try_from(peer.len())?,
    )?;
    let mut link = support::Link::new(
        vec![ReceiveEvent::Frame(event), ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(link.sent.as_slice(), &[probe.frame().to_vec()]);
    let observation = report.observations().first().ok_or("missing MKA posture")?;
    assert_eq!(observation.source_mac(), mac(2)?);
    let posture = observation.posture();
    assert_eq!(posture.version(), 3);
    assert_eq!(posture.key_server_priority(), 5);
    assert!(posture.key_server());
    assert!(posture.macsec_desired());
    assert_eq!(posture.capability(), MkaMacsecCapability::Confidentiality);
    assert_eq!(posture.sci(), [2, 0, 0, 0, 0, 2, 0, 7]);
    assert!(posture.key_use_present());
    assert!(posture.distributed_sak_present());
    assert_eq!(posture.cipher_suite(), Some([0, 0x80, 0xc2, 0, 1, 0, 0, 1]));
    assert!(!posture.cryptographically_verified());
    Ok(())
}

#[test]
fn malformed_mka_is_not_retained_as_posture() -> Result<(), Box<dyn Error>> {
    let probe = MkaPostureProbe::new(mac(1)?, limits()?)?;
    let mut peer = mka_frame(mac(2)?)?;
    peer.pop();
    let event = support::captured(
        peer.clone(),
        Some(support::identity()?),
        u32::try_from(peer.len())?,
    )?;
    let mut link = support::Link::new(
        vec![ReceiveEvent::Frame(event), ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert!(report.observations().is_empty());
    assert_eq!(report.malformed_candidates(), 1);
    Ok(())
}

#[test]
fn implicit_28_byte_distributed_sak_and_capability_three_decode_cleanly()
-> Result<(), Box<dyn Error>> {
    // 32-byte Basic (capability=0b11 -> 0xf0) + 32-byte implicit Distributed SAK (4+28) + 16-byte ICV = 80 bytes
    let mut body = [0_u8; 80];
    body[0] = 3;
    body[1] = 16;
    body[2] = 0xf0;
    body[3] = 28;
    body[4..10].copy_from_slice(&mac(2)?.bytes());
    body[10..12].copy_from_slice(&1_u16.to_be_bytes());
    body[32..36].copy_from_slice(&[4, 0, 0, 28]);
    // Non-zero wrapped-key bytes must NOT be misread as an explicit cipher suite
    body[40..48].copy_from_slice(&[0xaa; 8]);
    let peer = encode_mka_ethernet(mac(2)?, &body)?;
    let probe = MkaPostureProbe::new(mac(1)?, limits()?)?;
    let event = support::captured(
        peer.clone(),
        Some(support::identity()?),
        u32::try_from(peer.len())?,
    )?;
    let mut link = support::Link::new(
        vec![ReceiveEvent::Frame(event), ReceiveEvent::TimedOut],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    let posture = report
        .observations()
        .first()
        .ok_or("missing MKA posture")?
        .posture();
    assert_eq!(
        posture.capability(),
        MkaMacsecCapability::ConfidentialityWithOffsets
    );
    assert!(posture.distributed_sak_present());
    assert_eq!(posture.cipher_suite(), None);
    Ok(())
}

fn encode_mka_to(
    source: [u8; 6],
    destination: [u8; 6],
    packet_type: u8,
    body: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut eapol = vec![0_u8; body.len() + 4];
    encode_eapol(
        &EapolFrame {
            header: EapolHeader {
                version: 3,
                packet_type,
                body_length: u16::try_from(body.len())?,
            },
            body,
        },
        &mut eapol,
    )?;
    let ethernet = EthernetFrame {
        destination,
        source,
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(0x888e),
        payload: &eapol,
        padding: &[],
    };
    let mut frame = vec![0_u8; l2_core::encoded_len(&ethernet)?];
    l2_core::encode(&ethernet, &mut frame)?;
    Ok(frame)
}

#[test]
fn decodes_unicast_versions_capabilities_and_word_aligned_parameter_sets()
-> Result<(), Box<dyn Error>> {
    // Version 1, unicast to local MAC, capability=NotImplemented (0), non-word-aligned vendor param (len=5 -> padded to 8), 0-byte Distributed SAK
    let mut body1 = [0_u8; 64];
    body1[0] = 1;
    body1[1] = 200;
    body1[2] = 0x00; // key_server=false, desired=false, cap=0
    body1[3] = 28;
    // Unknown param kind 7 with length 5 -> 4 header + align_word(5)=8 = 12 bytes (32..44)
    body1[32..36].copy_from_slice(&[7, 0, 0, 5]);
    // 0-byte Distributed SAK (44..48), followed by 16-byte ICV (48..64)
    body1[44..48].copy_from_slice(&[4, 0, 0, 0]);
    let unicast = encode_mka_to(mac(2)?.bytes(), mac(1)?.bytes(), EAPOL_PACKET_MKA, &body1)?;

    // Version 2, capability=Integrity (1), non-standard 16-byte Distributed SAK (not flagged)
    let mut body2 = [0_u8; 68];
    body2[0] = 2;
    body2[1] = 10;
    body2[2] = 0x50; // desired=true, cap=1 (Integrity)
    body2[3] = 28;
    body2[32..36].copy_from_slice(&[4, 0, 0, 16]);
    let integrity = encode_mka_ethernet(mac(3)?, &body2)?;

    let to_event = |frame: Vec<u8>| -> Result<ReceiveEvent, Box<dyn Error>> {
        let len = u32::try_from(frame.len())?;
        Ok(ReceiveEvent::Frame(support::captured(
            frame,
            Some(support::identity()?),
            len,
        )?))
    };

    let probe = MkaPostureProbe::new(mac(1)?, limits()?)?;
    let mut link = support::Link::new(
        vec![
            to_event(unicast)?,
            to_event(integrity)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert_eq!(report.observations().len(), 2);
    assert_eq!(report.malformed_candidates(), 0);
    assert_eq!(report.unmatched_packets(), 0);

    let p1 = report.observations().first().ok_or("first")?.posture();
    assert_eq!(p1.version(), 1);
    assert!(!p1.key_server());
    assert!(!p1.macsec_desired());
    assert_eq!(p1.capability(), MkaMacsecCapability::NotImplemented);
    assert!(p1.distributed_sak_present());
    assert!(!p1.key_use_present());
    assert_eq!(p1.cipher_suite(), None);
    assert!(p1.icv_present());

    let p2 = report.observations().get(1).ok_or("second")?.posture();
    assert_eq!(p2.version(), 2);
    assert_eq!(p2.capability(), MkaMacsecCapability::Integrity);
    assert!(!p2.distributed_sak_present());
    Ok(())
}

#[test]
fn separates_malformed_mka_candidates_from_unrelated_frames() -> Result<(), Box<dyn Error>> {
    let probe = MkaPostureProbe::new(mac(1)?, limits()?)?;

    // Unrelated frames (unmatched_packets):
    // 1. Own source MAC
    let own_source = mka_frame(mac(1)?)?;
    // 2. Non-MKA EAPOL packet (EAPOL-Start type 1)
    let eapol_start = encode_mka_to(mac(2)?.bytes(), [1, 0x80, 0xc2, 0, 0, 3], 1, &[])?;
    // 3. Wrong unicast destination
    let wrong_dst = encode_mka_to(mac(2)?.bytes(), mac(9)?.bytes(), EAPOL_PACKET_MKA, &[0; 48])?;

    // Malformed MKA candidates (malformed_candidates):
    // 1. Version 0
    let mut bad_ver = [0_u8; 48];
    bad_ver[0] = 0;
    bad_ver[3] = 28;
    let ver0 = encode_mka_ethernet(mac(2)?, &bad_ver)?;
    // 2. Body length not a multiple of 4 (50 bytes)
    let mut unaligned = [0_u8; 50];
    unaligned[0] = 3;
    unaligned[3] = 28;
    let bad_align = encode_mka_ethernet(mac(2)?, &unaligned)?;
    // 3. Basic body length < 28
    let mut short_basic = [0_u8; 48];
    short_basic[0] = 3;
    short_basic[3] = 24;
    let bad_basic = encode_mka_ethernet(mac(2)?, &short_basic)?;
    // 4. Parameter set overrunning into ICV
    let mut overrun = [0_u8; 52];
    overrun[0] = 3;
    overrun[3] = 28;
    overrun[32..36].copy_from_slice(&[3, 0, 0, 8]);
    let bad_param = encode_mka_ethernet(mac(2)?, &overrun)?;
    // 5. Multicast Ethernet source MAC
    let mut valid_body = [0_u8; 48];
    valid_body[0] = 3;
    valid_body[3] = 28;
    let multicast_src = encode_mka_to(
        [3, 0, 0, 0, 0, 2],
        [1, 0x80, 0xc2, 0, 0, 3],
        EAPOL_PACKET_MKA,
        &valid_body,
    )?;
    // 6. More than 64 parameter sets (65 zero-length parameter sets = 260 bytes)
    let mut too_many = vec![0_u8; 32 + 65 * 4 + 16];
    *too_many.first_mut().ok_or("v")? = 3;
    *too_many.get_mut(3).ok_or("len")? = 28;
    for index in 0..65 {
        *too_many.get_mut(32 + index * 4).ok_or("kind")? = 7;
    }
    let over_param_cap = encode_mka_ethernet(mac(2)?, &too_many)?;

    let to_event = |frame: Vec<u8>| -> Result<ReceiveEvent, Box<dyn Error>> {
        let len = u32::try_from(frame.len())?;
        Ok(ReceiveEvent::Frame(support::captured(
            frame,
            Some(support::identity()?),
            len,
        )?))
    };

    let mut link = support::Link::new(
        vec![
            to_event(own_source)?,
            to_event(eapol_start)?,
            to_event(wrong_dst)?,
            to_event(ver0)?,
            to_event(bad_align)?,
            to_event(bad_basic)?,
            to_event(bad_param)?,
            to_event(multicast_src)?,
            to_event(over_param_cap)?,
            ReceiveEvent::TimedOut,
        ],
        Some(0),
    )?;
    let report = probe.run(&mut link, &AtomicBool::new(false))?;
    assert!(report.observations().is_empty());
    assert_eq!(report.unmatched_packets(), 3);
    assert_eq!(report.malformed_candidates(), 6);
    Ok(())
}
