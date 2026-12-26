//! IEEE DCBX organizational TLV encoding and peer LLDP decoding

use l2_codecs::{LldpFrame, Tlv, Validity};
use l2_core::MacAddress;

use super::super::lldp_wire::{LldpWireError, encode_lldp_frame};
use super::probe::{DcbxPeerIdentity, DecodedDcbxPeer};
use super::types::{
    APPLICATION_PRIORITY_SUBTYPE, DCBX_MAX_APPLICATIONS, DcbxApplication, DcbxApplicationSelector,
    DcbxError, DcbxEts, DcbxPfc, DcbxProfile, DcbxTsa, ETS_CONFIGURATION_SUBTYPE, IEEE_8021_OUI,
    PFC_CONFIGURATION_SUBTYPE,
};

pub(super) fn encode_frame(
    source_mac: MacAddress,
    profile: &DcbxProfile,
) -> Result<Vec<u8>, DcbxError> {
    let ets = encode_ets(profile.ets());
    let pfc = encode_pfc(profile.pfc());
    let applications = encode_applications(profile.applications());
    encode_lldp_frame(
        source_mac,
        profile.port_id(),
        profile.ttl_seconds(),
        &[
            Tlv {
                kind: 127,
                value: &ets,
                offset: 0,
            },
            Tlv {
                kind: 127,
                value: &pfc,
                offset: 0,
            },
            Tlv {
                kind: 127,
                value: &applications,
                offset: 0,
            },
        ],
    )
    .map_err(|error| match error {
        LldpWireError::Lldp(inner) => DcbxError::LldpEncode(inner),
        LldpWireError::Ethernet(inner) => DcbxError::EthernetEncode(inner),
    })
}

fn encode_ets(ets: &DcbxEts) -> [u8; 25] {
    let mut value = [0_u8; 25];
    value[..3].copy_from_slice(&IEEE_8021_OUI);
    value[3] = ETS_CONFIGURATION_SUBTYPE;
    value[4] = u8::from(ets.willing()) << 7
        | u8::from(ets.credit_based_shaper()) << 6
        | encode_class_count(ets.max_traffic_classes());
    let (class_pairs, remainder) = ets.priority_to_class().as_chunks::<2>();
    debug_assert_eq!(remainder, []);
    for (destination, [high, low]) in value[5..9].iter_mut().zip(class_pairs) {
        *destination = high << 4 | low;
    }
    value[9..17].copy_from_slice(ets.class_bandwidth());
    for (destination, algorithm) in value[17..25].iter_mut().zip(*ets.algorithms()) {
        *destination = algorithm.wire();
    }
    value
}

fn encode_pfc(pfc: DcbxPfc) -> [u8; 6] {
    let mut value = [0_u8; 6];
    value[..3].copy_from_slice(&IEEE_8021_OUI);
    value[3] = PFC_CONFIGURATION_SUBTYPE;
    value[4] = u8::from(pfc.willing()) << 7
        | u8::from(pfc.macsec_bypass_capable()) << 6
        | encode_class_count(pfc.max_traffic_classes());
    value[5] = pfc.enabled_priorities();
    value
}

fn encode_applications(applications: &[DcbxApplication]) -> Vec<u8> {
    let mut value = Vec::with_capacity(5 + applications.len() * 3);
    value.extend_from_slice(&IEEE_8021_OUI);
    value.push(APPLICATION_PRIORITY_SUBTYPE);
    value.push(0);
    for application in applications {
        value.push(application.priority() << 5 | application.selector().wire());
        value.extend_from_slice(&application.protocol().to_be_bytes());
    }
    value
}

const fn encode_class_count(count: u8) -> u8 {
    if count == 8 { 0 } else { count }
}

pub(super) fn decode_peer_lldp(decoded: &LldpFrame<'_>) -> Option<DecodedDcbxPeer> {
    if decoded.validity != Validity::Valid {
        return None;
    }
    let mut chassis = None;
    let mut port = None;
    let mut ttl = None;
    let mut ets = None;
    let mut pfc = None;
    let mut applications = None;
    for tlv in &decoded.tlvs {
        match (tlv.kind, tlv.value) {
            (1, [subtype, id @ ..]) if *subtype != 0 && !id.is_empty() => {
                set_unique(&mut chassis, tlv.value.to_vec())?;
            }
            // Accept any valid LLDP Port ID subtype (1..=7) and retain the subtype byte in peer identity
            (2, [subtype, id @ ..]) if (1..=7).contains(subtype) && !id.is_empty() => {
                set_unique(&mut port, tlv.value.to_vec())?;
            }
            (3, bytes) => {
                set_unique(&mut ttl, u16::from_be_bytes(bytes.try_into().ok()?))?;
            }
            (127, [0, 0x80, 0xc2, ETS_CONFIGURATION_SUBTYPE, body @ ..]) => {
                set_unique(&mut ets, decode_ets(body)?)?;
            }
            (127, [0, 0x80, 0xc2, PFC_CONFIGURATION_SUBTYPE, body @ ..]) => {
                set_unique(&mut pfc, decode_pfc(body)?)?;
            }
            (127, [0, 0x80, 0xc2, APPLICATION_PRIORITY_SUBTYPE, body @ ..]) => {
                set_unique(&mut applications, decode_applications(body)?)?;
            }
            _ => {}
        }
    }
    if ttl? == 0 {
        return None;
    }
    let mut applications = applications?;
    // Normalize peer application entries with the same sort order used by DcbxProfile::new
    applications.sort_unstable();
    if applications
        .windows(2)
        .any(|pair| matches!(pair, [left, right] if left == right))
    {
        return None;
    }
    Some(DecodedDcbxPeer {
        identity: DcbxPeerIdentity {
            chassis_id: chassis?,
            port_id: port?,
        },
        ets: ets?,
        pfc: pfc?,
        applications,
    })
}

fn set_unique<T>(slot: &mut Option<T>, value: T) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(value);
    Some(())
}

fn decode_ets(body: &[u8]) -> Option<DcbxEts> {
    let [flags, mappings @ ..] = body else {
        return None;
    };
    let (mapping_bytes, remainder) = mappings.split_at_checked(4)?;
    let (bandwidth, algorithms) = remainder.split_at_checked(8)?;
    if algorithms.len() != 8 {
        return None;
    }
    let mut priority_to_class = [0_u8; 8];
    let (class_pairs, remainder) = priority_to_class.as_chunks_mut::<2>();
    debug_assert_eq!(remainder, []);
    for (classes, encoded) in class_pairs.iter_mut().zip(mapping_bytes) {
        let [high, low] = classes;
        *high = encoded >> 4;
        *low = encoded & 0x0f;
    }
    let class_bandwidth: [u8; 8] = bandwidth.try_into().ok()?;
    let mut decoded_algorithms = [DcbxTsa::Strict; 8];
    for (slot, value) in decoded_algorithms.iter_mut().zip(algorithms) {
        *slot = DcbxTsa::from_wire(*value)?;
    }
    DcbxEts::new(
        flags & 0x80 != 0,
        flags & 0x40 != 0,
        decode_class_count(flags & 7),
        priority_to_class,
        class_bandwidth,
        decoded_algorithms,
    )
    .ok()
}

fn decode_pfc(body: &[u8]) -> Option<DcbxPfc> {
    let [flags, enabled] = *body else {
        return None;
    };
    DcbxPfc::new(
        flags & 0x80 != 0,
        flags & 0x40 != 0,
        decode_class_count(flags & 0x0f),
        enabled,
    )
    .ok()
}

fn decode_applications(body: &[u8]) -> Option<Vec<DcbxApplication>> {
    let [0, entries @ ..] = body else {
        return None;
    };
    let (entries, tail) = entries.as_chunks::<3>();
    if !tail.is_empty() || entries.is_empty() || entries.len() > DCBX_MAX_APPLICATIONS {
        return None;
    }
    entries
        .iter()
        .map(|[flags, high, low]| {
            DcbxApplication::new(
                flags >> 5,
                DcbxApplicationSelector::from_wire(flags & 7)?,
                u16::from_be_bytes([*high, *low]),
            )
            .ok()
        })
        .collect()
}

const fn decode_class_count(encoded: u8) -> u8 {
    if encoded == 0 { 8 } else { encoded }
}
