use std::error::Error;

use l2_active::dot1x::{EapolKeyError, EapolKeyRelay, EapolKeyRelayDirection, EapolKeyRelayFrame};
use l2_codecs::dot1x::{
    EAPOL_ETHERTYPE, EAPOL_HEADER_LEN, EAPOL_PACKET_KEY, EapolFrame, EapolHeader, encode_eapol,
};
use l2_core::{EthernetFrame, FrameField};
use l2_onpath::MacAddress;

const AUTH: [u8; 6] = [2, 0, 0, 0, 0, 1];
const SUPP: [u8; 6] = [2, 0, 0, 0, 0, 2];
const PAE: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 3];

fn key_frame(
    source: [u8; 6],
    destination: [u8; 6],
    replay: u64,
    key_info: u16,
    key_data: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut body = vec![0_u8; 95 + key_data.len()];
    *body.get_mut(0).ok_or("missing descriptor type")? = 2;
    body.get_mut(1..3)
        .ok_or("missing key info")?
        .copy_from_slice(&key_info.to_be_bytes());
    body.get_mut(3..5)
        .ok_or("missing key length")?
        .copy_from_slice(&16_u16.to_be_bytes());
    body.get_mut(5..13)
        .ok_or("missing replay counter")?
        .copy_from_slice(&replay.to_be_bytes());
    body.get_mut(13..45).ok_or("missing nonce")?.fill(0x11);
    body.get_mut(77..93).ok_or("missing MIC")?.fill(0x22);
    body.get_mut(93..95)
        .ok_or("missing key-data length")?
        .copy_from_slice(&u16::try_from(key_data.len())?.to_be_bytes());
    body.get_mut(95..)
        .ok_or("missing key data")?
        .copy_from_slice(key_data);
    let packet = EapolFrame {
        header: EapolHeader {
            version: 2,
            packet_type: EAPOL_PACKET_KEY,
            body_length: u16::try_from(body.len())?,
        },
        body: &body,
    };
    let mut eapol = vec![0_u8; EAPOL_HEADER_LEN + body.len()];
    encode_eapol(&packet, &mut eapol)?;
    let ethernet = EthernetFrame {
        destination,
        source,
        vlan_tags: Vec::new(),
        field: FrameField::EtherType(EAPOL_ETHERTYPE),
        payload: &eapol,
        padding: &[],
    };
    let mut output = vec![0_u8; l2_core::encoded_len(&ethernet)?];
    l2_core::encode(&ethernet, &mut output)?;
    Ok(output)
}

#[test]
fn key_decoder_reports_typed_posture_without_claiming_mic_verification()
-> Result<(), Box<dyn Error>> {
    // Descriptor version 2, pairwise, install, ACK, MIC, secure and encrypted key data
    let info = 2 | (1 << 3) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 12);
    let frame = key_frame(AUTH, PAE, 42, info, &[1, 2, 3])?;
    let decoded = EapolKeyRelayFrame::decode(&frame)?;
    let posture = decoded.posture();
    assert_eq!(posture.descriptor_type(), 2);
    assert_eq!(posture.descriptor_version(), 2);
    assert_eq!(posture.key_length(), 16);
    assert_eq!(posture.replay_counter(), 42);
    assert_eq!(posture.nonce(), &[0x11; 32]);
    assert_eq!(posture.key_data_length(), 3);
    assert!(posture.pairwise());
    assert!(posture.install());
    assert!(posture.acknowledgement());
    assert!(posture.mic_present());
    assert!(posture.mic_field_nonzero());
    assert!(posture.secure());
    assert!(posture.encrypted_key_data());
    assert!(!posture.cryptographically_verified());
    Ok(())
}

#[test]
fn key_decoder_rejects_truncated_or_inconsistent_key_data() -> Result<(), Box<dyn Error>> {
    let mut frame = key_frame(AUTH, PAE, 1, 2 | (1 << 7), &[1, 2])?;
    // Declared Key Data Length lies at Ethernet + EAPOL + descriptor offset 93
    let offset = 14 + EAPOL_HEADER_LEN + 93;
    frame
        .get_mut(offset..offset + 2)
        .ok_or("missing key-data length")?
        .copy_from_slice(&3_u16.to_be_bytes());
    assert_eq!(
        EapolKeyRelayFrame::decode(&frame),
        Err(EapolKeyError::KeyDataLengthMismatch {
            declared: 3,
            available: 2,
        })
    );
    frame.truncate(40);
    assert!(matches!(
        EapolKeyRelayFrame::decode(&frame),
        Err(EapolKeyError::InvalidEapol | EapolKeyError::TruncatedDescriptor { .. })
    ));
    Ok(())
}

#[test]
fn bounded_relay_pins_peers_preserves_eapol_and_enforces_direction() -> Result<(), Box<dyn Error>> {
    let auth = MacAddress::new(AUTH)?;
    let supp = MacAddress::new(SUPP)?;
    let mut relay = EapolKeyRelay::new(auth, supp, 4)?;
    let message_one = key_frame(AUTH, PAE, 9, 2 | (1 << 3) | (1 << 7), &[])?;
    let relayed = relay.accept(&message_one)?;
    assert_eq!(
        relayed.direction(),
        EapolKeyRelayDirection::AuthenticatorToSupplicant
    );
    let encoded = l2_core::decode(relayed.frame())?;
    assert_eq!(encoded.source, AUTH);
    assert_eq!(encoded.destination, SUPP);
    assert_eq!(encoded.payload, l2_core::decode(&message_one)?.payload);

    // Supplicant response must clear the ACK bit and preserve the replay counter
    let message_two = key_frame(SUPP, AUTH, 9, 2 | (1 << 3) | (1 << 8), &[])?;
    let relayed = relay.accept(&message_two)?;
    assert_eq!(
        relayed.direction(),
        EapolKeyRelayDirection::SupplicantToAuthenticator
    );
    assert_eq!(relay.accepted_frames(), 2);

    let wrong_direction = key_frame(SUPP, AUTH, 10, 2 | (1 << 7), &[])?;
    assert_eq!(
        relay.accept(&wrong_direction),
        Err(EapolKeyError::DirectionFlags)
    );
    Ok(())
}

#[test]
fn bounded_relay_allows_exact_retransmission_but_rejects_replay_regression()
-> Result<(), Box<dyn Error>> {
    let mut relay = EapolKeyRelay::new(MacAddress::new(AUTH)?, MacAddress::new(SUPP)?, 4)?;
    let message = key_frame(AUTH, PAE, 10, 2 | (1 << 7), &[])?;
    relay.accept(&message)?;
    relay.accept(&message)?;
    assert_eq!(relay.retransmissions(), 1);

    let response = key_frame(SUPP, AUTH, 9, 2 | (1 << 8), &[])?;
    assert_eq!(
        relay.accept(&response),
        Err(EapolKeyError::ReplayRegression {
            previous: 10,
            observed: 9
        })
    );
    Ok(())
}

#[test]
fn bounded_relay_rejects_unknown_sources_and_enforces_frame_budget() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        EapolKeyRelay::new(MacAddress::new(AUTH)?, MacAddress::new(AUTH)?, 2),
        Err(EapolKeyError::Loop)
    );
    assert_eq!(
        EapolKeyRelay::new(MacAddress::new(AUTH)?, MacAddress::new(SUPP)?, 0),
        Err(EapolKeyError::InvalidFrameBudget)
    );
    let mut relay = EapolKeyRelay::new(MacAddress::new(AUTH)?, MacAddress::new(SUPP)?, 2)?;
    let first = key_frame(AUTH, PAE, 1, 2 | (1 << 7), &[])?;
    let second = key_frame(SUPP, AUTH, 1, 2 | (1 << 8), &[])?;
    relay.accept(&first)?;
    relay.accept(&second)?;
    assert_eq!(
        relay.accept(&first),
        Err(EapolKeyError::FrameBudgetExhausted)
    );
    let stranger = key_frame([2, 0, 0, 0, 0, 9], PAE, 2, 2 | (1 << 7), &[])?;
    let mut fresh = EapolKeyRelay::new(MacAddress::new(AUTH)?, MacAddress::new(SUPP)?, 2)?;
    assert_eq!(fresh.accept(&stranger), Err(EapolKeyError::WrongSource));
    Ok(())
}
