//! `HSRPv1` frame encoding, gratuitous ARP generation, and return classification

use std::net::Ipv4Addr;

use l2_core::{FrameField, MacAddress};

use crate::{
    session::CollectAction,
    wire::{ARP_ETHER_TYPE, arp_reply_payload, encode_ethernet_array, encode_ipv4_udp_array},
};

use super::super::{HsrpObservation, HsrpOpcode, HsrpState, wire};
use super::types::{
    FRAME_LEN, HSRP_ACTIVE_STATE, HSRP_BODY_LEN, HSRP_COUP, HSRP_DESTINATION_IP,
    HSRP_DESTINATION_MAC, HSRP_HELLO, HSRP_PORT, HSRP_SPEAK_STATE, HsrpAdvertisementProfile,
    HsrpProbeError, HsrpProfile,
};

pub(super) fn classify_hsrp(
    frame: l2_capture::CapturedFrame,
    group: u8,
) -> CollectAction<HsrpObservation> {
    wire::classify(frame.bytes(), Some(group)).map_or(CollectAction::Unmatched, |evidence| {
        CollectAction::Retain(HsrpObservation { frame, evidence })
    })
}

pub(super) fn encode_hsrp(
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    profile: HsrpProfile,
    opcode: u8,
) -> Result<[u8; FRAME_LEN], HsrpProbeError> {
    let HsrpProfile {
        virtual_ip,
        group,
        hello_seconds,
        hold_seconds,
        authentication,
    } = profile;
    let (opcode, state) = if opcode == HSRP_COUP {
        (HsrpOpcode::Coup, HsrpState::Speak)
    } else {
        (HsrpOpcode::Hello, HsrpState::Active)
    };
    encode_hsrp_profile(
        source_mac,
        source_ip,
        HsrpAdvertisementProfile {
            virtual_ip,
            group,
            hello_seconds,
            hold_seconds,
            priority: 255,
            opcode,
            state,
            authentication,
        },
    )
}

pub(super) fn encode_hsrp_profile(
    source_mac: MacAddress,
    source_ip: Ipv4Addr,
    profile: HsrpAdvertisementProfile,
) -> Result<[u8; FRAME_LEN], HsrpProbeError> {
    let mut body = [0_u8; HSRP_BODY_LEN];
    // HSRPv1 starts with the protocol version followed by the opcode. Reversing these fields
    // still produces a checksummed datagram but changes the control message on the wire.
    body[..8].copy_from_slice(&[
        0,
        opcode_byte(profile.opcode),
        state_byte(profile.state),
        profile.hello_seconds,
        profile.hold_seconds,
        profile.priority,
        profile.group,
        0,
    ]);
    body[8..16].copy_from_slice(&profile.authentication);
    body[16..20].copy_from_slice(&profile.virtual_ip.octets());

    encode_ipv4_udp_array::<FRAME_LEN>(
        HSRP_DESTINATION_MAC,
        source_mac.bytes(),
        source_ip,
        HSRP_DESTINATION_IP,
        1,
        HSRP_PORT,
        HSRP_PORT,
        &body,
    )
    .ok_or(HsrpProbeError::Encode)
}

const fn opcode_byte(opcode: HsrpOpcode) -> u8 {
    match opcode {
        HsrpOpcode::Hello => HSRP_HELLO,
        HsrpOpcode::Coup => HSRP_COUP,
        HsrpOpcode::Resign => 2,
    }
}

const fn state_byte(state: HsrpState) -> u8 {
    match state {
        HsrpState::Initial => 0,
        HsrpState::Learn => 1,
        HsrpState::Listen => 2,
        HsrpState::Speak => HSRP_SPEAK_STATE,
        HsrpState::Standby => 8,
        HsrpState::Active => HSRP_ACTIVE_STATE,
    }
}

pub(super) fn encode_gratuitous_arp(
    virtual_mac: MacAddress,
    virtual_ip: Ipv4Addr,
) -> Result<[u8; FRAME_LEN], HsrpProbeError> {
    // A broadcast ARP reply makes both sender and target name the virtual binding
    let payload = arp_reply_payload(virtual_mac.bytes(), virtual_ip, [0xff; 6], virtual_ip);
    encode_ethernet_array::<FRAME_LEN>(
        [0xff; 6],
        virtual_mac.bytes(),
        &[],
        FrameField::EtherType(ARP_ETHER_TYPE),
        &payload,
        20,
    )
    .ok_or(HsrpProbeError::Encode)
}
