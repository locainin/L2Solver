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
