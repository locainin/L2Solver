use std::{error::Error, time::Duration};

use l2_active::{
    Limits,
    dot1x::{
        EapolKeyError, EapolKeyMonitor, EapolKeyRelay, EapolKeyRelayDirection, EapolKeyRelayFrame,
        EapolKeyRelayProbe,
    },
};
use l2_codecs::dot1x::{
    EAPOL_ETHERTYPE, EAPOL_HEADER_LEN, EAPOL_PACKET_KEY, EapolFrame, EapolHeader, encode_eapol,
};
use l2_core::MacAddress;
use l2_core::{EthernetFrame, FrameField};

const AUTH: [u8; 6] = [2, 0, 0, 0, 0, 1];
const SUPP: [u8; 6] = [2, 0, 0, 0, 0, 2];
const PAE: [u8; 6] = [1, 0x80, 0xc2, 0, 0, 3];

fn limits() -> Result<Limits, Box<dyn Error>> {
    Ok(Limits::new(Duration::from_secs(1), 8, 64 * 1024)?)
}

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
        vlan_tags: l2_core::VlanTags::new(),
        field: FrameField::EtherType(EAPOL_ETHERTYPE),
        payload: &eapol,
        padding: &[],
    };
    let mut output = vec![0_u8; l2_core::encoded_len(&ethernet)?];
    l2_core::encode(&ethernet, &mut output)?;
    Ok(output)
}

#[test]
fn key_decoder_reports_posture_and_rejects_malformed_lengths() -> Result<(), Box<dyn Error>> {
    // Descriptor version 2, pairwise, install, ACK, MIC, secure and encrypted key data
    let info = 2 | (1 << 3) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 12);
    let decoded = EapolKeyRelayFrame::decode(&key_frame(AUTH, PAE, 42, info, &[1, 2, 3])?)?;
    let posture = decoded.posture();
    assert_eq!(
        (
            posture.descriptor_type(),
            posture.descriptor_version(),
            posture.key_length(),
            posture.replay_counter(),
            posture.key_data_length()
        ),
        (2, 2, 16, 42, 3)
    );
    assert_eq!(posture.nonce(), &[0x11; 32]);
    assert!(
        posture.pairwise()
            && posture.install()
            && posture.acknowledgement()
            && posture.mic_present()
            && posture.mic_field_nonzero()
            && posture.secure()
            && posture.encrypted_key_data()
            && !posture.cryptographically_verified()
    );

    let mut frame = key_frame(AUTH, PAE, 1, 2 | (1 << 7), &[1, 2])?;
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
fn bounded_relay_enforces_peers_direction_replay_and_budget() -> Result<(), Box<dyn Error>> {
    let (auth, supp) = (MacAddress::new(AUTH)?, MacAddress::new(SUPP)?);
    assert_eq!(EapolKeyRelay::new(auth, auth, 2), Err(EapolKeyError::Loop));
    assert_eq!(
        EapolKeyRelay::new(auth, supp, 0),
        Err(EapolKeyError::InvalidFrameBudget)
    );

    let mut relay = EapolKeyRelay::new(auth, supp, 4)?;
    let msg1 = key_frame(AUTH, PAE, 9, 2 | (1 << 3) | (1 << 7), &[])?;
    let relayed = relay.accept(&msg1)?;
    assert_eq!(
        relayed.direction(),
        EapolKeyRelayDirection::AuthenticatorToSupplicant
    );
    let encoded = l2_core::decode(relayed.frame())?;
    assert_eq!((encoded.source, encoded.destination), (AUTH, SUPP));
    assert_eq!(encoded.payload, l2_core::decode(&msg1)?.payload);

    // Exact retransmission is allowed; replay regression and wrong direction are rejected
    relay.accept(&msg1)?;
    assert_eq!(relay.retransmissions(), 1);
    let msg2 = key_frame(SUPP, AUTH, 9, 2 | (1 << 3) | (1 << 8), &[])?;
    assert_eq!(
        relay.accept(&msg2)?.direction(),
        EapolKeyRelayDirection::SupplicantToAuthenticator
    );
    assert_eq!(relay.accepted_frames(), 3);
    assert_eq!(
        relay.accept(&key_frame(SUPP, AUTH, 10, 2 | (1 << 7), &[])?),
        Err(EapolKeyError::DirectionFlags)
    );
    assert_eq!(
        relay.accept(&key_frame(SUPP, AUTH, 8, 2 | (1 << 8), &[])?),
        Err(EapolKeyError::ReplayRegression {
            previous: 9,
            observed: 8,
        })
    );
    assert_eq!(
        relay.accept(&key_frame([2, 0, 0, 0, 0, 9], PAE, 10, 2 | (1 << 7), &[])?),
        Err(EapolKeyError::WrongSource)
    );

    let mut capped = EapolKeyRelay::new(auth, supp, 2)?;
    capped.accept(&msg1)?;
    capped.accept(&msg2)?;
    assert_eq!(
        capped.accept(&msg1),
        Err(EapolKeyError::FrameBudgetExhausted)
    );
    Ok(())
}

#[test]
fn typed_monitor_and_probe_reconstruct_pinned_direction_and_redact_debug()
-> Result<(), Box<dyn Error>> {
    let (auth, supp) = (MacAddress::new(AUTH)?, MacAddress::new(SUPP)?);
    let captured = key_frame(AUTH, PAE, 42, 2 | (1 << 3) | (1 << 7), &[1, 2, 3])?;
    let monitor = EapolKeyMonitor::new(
        auth,
        supp,
        EapolKeyRelayDirection::AuthenticatorToSupplicant,
        limits()?,
    )?;
    let observed = monitor.inspect(&captured)?;
    assert_eq!(
        (observed.source(), observed.posture().replay_counter()),
        (auth, 42)
    );

    let mut relay = EapolKeyRelay::new(auth, supp, 2)?;
    let admitted = relay.accept(&captured)?;
    let probe = EapolKeyRelayProbe::from_eapol(
        auth,
        supp,
        admitted.direction(),
        admitted.eapol(),
        limits()?,
    )?;
    assert_eq!((probe.source(), probe.destination()), (auth, supp));
    assert_eq!(probe.frame(), admitted.frame());

    assert_eq!(
        EapolKeyRelayProbe::from_eapol(
            auth,
            supp,
            EapolKeyRelayDirection::SupplicantToAuthenticator,
            admitted.eapol(),
            limits()?,
        ),
        Err(EapolKeyError::DirectionFlags)
    );
    assert_eq!(
        EapolKeyRelayProbe::from_eapol(
            auth,
            supp,
            EapolKeyRelayDirection::AuthenticatorToSupplicant,
            &[2, 3, 0, 1, 2],
            limits()?,
        ),
        Err(EapolKeyError::TruncatedDescriptor { available: 1 })
    );

    assert!(!format!("{probe:?}").contains("eapol: ["));
    assert!(!format!("{probe:?}").contains("frame: ["));
    assert!(!format!("{admitted:?}").contains("eapol: ["));
    assert!(!format!("{relay:?}").contains("last_eapol: ["));
    Ok(())
}
