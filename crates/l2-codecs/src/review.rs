//! Non-identifying scalar projections for offline frame comparison

mod cisco;
mod dhcp;
mod discovery;
mod membership;
mod neighbor;
mod port_access;
mod tree;

use crate::passive::{self, Protocol, link::decode_network_frame};
use l2_capture::LinkType;
use l2_core::{FrameField, VlanTag};
use std::collections::BTreeMap;

type Fields = BTreeMap<&'static str, u64>;

/// Return diagnostic scalars for supported saved frames
///
/// A malformed or unsupported body contributes no protocol fields. Independently
/// decoded tag metadata remains available. No packet identifiers are projected.
#[must_use]
pub fn fields(link: LinkType, bytes: &[u8]) -> BTreeMap<&'static str, u64> {
    // ISL uses a length even when it exceeds the normal IEEE 802.3 limit
    if link == LinkType::Ethernet && matches!(bytes, [1 | 3, 0, 12, 0, 0, ..]) {
        return isl(bytes).unwrap_or_default();
    }
    let Some(frame) = decode_network_frame(link, bytes) else {
        return Fields::new();
    };
    let data = frame.payload();
    let mut result = match frame.field() {
        Some(FrameField::Length(_)) => frame.ethernet().and_then(llc),
        Some(FrameField::EtherType(kind @ (0x0800 | 0x86dd))) => internet(kind, data),
        Some(FrameField::EtherType(0x888e)) => port_access::eapol(data),
        Some(FrameField::EtherType(0x88e5)) => port_access::macsec(data),
        Some(FrameField::EtherType(0x88cc)) => discovery::lldp(data),
        Some(FrameField::EtherType(0x8809)) => lacp(data),
        Some(FrameField::EtherType(0x8847 | 0x8848)) => mpls(data),
        _ => None,
    }
    .unwrap_or_default();
    if let Some(ethernet) = frame.ethernet() {
        tags(&mut result, &ethernet.vlan_tags);
    }
    result
}

fn llc(frame: &l2_core::EthernetFrame<'_>) -> Option<Fields> {
    if let Some(bpdu) = frame.payload.strip_prefix(&[0x42, 0x42, 3]) {
        return tree::spanning_tree(bpdu);
    }
    // The passive classifier checks SNAP framing, OUI and protocol ID
    let observation = passive::fingerprint(frame)?;
    if observation.status != passive::FingerprintStatus::Observed {
        return None;
    }
    snap(observation.protocol, frame.payload.get(8..)?)
}

fn snap(protocol: Protocol, data: &[u8]) -> Option<Fields> {
    match protocol {
        Protocol::PvstPlus => tree::pvst(data),
        Protocol::Cdp => discovery::cdp(data),
        Protocol::Dtp => cisco::dtp(data),
        Protocol::Vtp => cisco::vtp(data),
        Protocol::Pagp => cisco::pagp(data),
        _ => None,
    }
}

fn tags(fields: &mut Fields, tags: &[VlanTag]) {
    if tags.is_empty() {
        return;
    }
    fields.insert("vlan.depth", tags.len() as u64);
    let mut priority_count = 0;
    // Preserve the boundary names for every depth, naming only intermediate tags by position
    for (index, tag) in tags.iter().enumerate() {
        let names = match index {
            0 => [
                "vlan.outer.tpid",
                "vlan.outer.pcp",
                "vlan.outer.dei",
                "vlan.outer.priority_tagged",
            ],
            _ if index + 1 == tags.len() => [
                "vlan.inner.tpid",
                "vlan.inner.pcp",
                "vlan.inner.dei",
                "vlan.inner.priority_tagged",
            ],
            1 => [
                "vlan.second.tpid",
                "vlan.second.pcp",
                "vlan.second.dei",
                "vlan.second.priority_tagged",
            ],
            _ => [
                "vlan.third.tpid",
                "vlan.third.pcp",
                "vlan.third.dei",
                "vlan.third.priority_tagged",
            ],
        };
        // Priority tags carry a zero in the twelve low VID bits
        let priority = u64::from(tag.tci.trailing_zeros() >= 12);
        priority_count += priority;
        let values = [
            u64::from(tag.tpid),
            (tag.tci >> 13).into(),
            ((tag.tci >> 12) & 1).into(),
            priority,
        ];
        fields.extend(names.into_iter().zip(values));
    }
    fields.insert("vlan.priority_count", priority_count);
}

fn mpls(data: &[u8]) -> Option<Fields> {
    // Stop at the bottom bit so payload bytes cannot extend a complete stack
    let (labels, _) = data.as_chunks::<4>();
    let [_, _, top, ttl] = *labels.first()?;
    let mut min_ttl = ttl;
    let (last, [_, _, bottom, bottom_ttl]) =
        labels
            .iter()
            .take(32)
            .enumerate()
            .find(|(_, [_, _, bits, hop])| {
                min_ttl = min_ttl.min(*hop);
                bits & 1 != 0
            })?;
    Some(Fields::from([
        ("mpls.stack_depth", last as u64 + 1),
        ("mpls.top_bos", (top & 1).into()),
        ("mpls.bottom_tc", ((bottom >> 1) & 7).into()),
        ("mpls.bottom_ttl", (*bottom_ttl).into()),
        ("mpls.min_ttl", min_ttl.into()),
        ("mpls.top_tc", u64::from((top >> 1) & 7)),
        ("mpls.top_ttl", ttl.into()),
    ]))
}

fn lacp(data: &[u8]) -> Option<Fields> {
    let data = data.strip_prefix(&[1, 1])?;
    let (actor, data) = lacp_state(data, 1)?;
    let (partner, data) = lacp_state(data, 2)?;
    let (collector, data) = data.split_first_chunk::<16>()?;
    // Require the collector and terminator, ignoring trailing reserved padding
    let [3, 16, hi, lo, ..] = *collector else {
        return None;
    };
    if !data.starts_with(&[0, 0]) {
        return None;
    }
    let mut fields = Fields::from([
        ("lacp.version", 1),
        (
            "lacp.collector_max_delay_us",
            u64::from(u16::from_be_bytes([hi, lo])) * 10,
        ),
        ("lacp.actor_state", actor.into()),
        ("lacp.partner_state", partner.into()),
    ]);
    // Both state octets use the same bit order. Timeout is a preference, not a measured interval
    for (bit, (a, p)) in [
        ("lacp.actor_active", "lacp.partner_active"),
        ("lacp.actor_short_timeout", "lacp.partner_short_timeout"),
        ("lacp.actor_aggregation", "lacp.partner_aggregation"),
        ("lacp.actor_synchronization", "lacp.partner_synchronization"),
        ("lacp.actor_collecting", "lacp.partner_collecting"),
        ("lacp.actor_distributing", "lacp.partner_distributing"),
        ("lacp.actor_defaulted", "lacp.partner_defaulted"),
        ("lacp.actor_expired", "lacp.partner_expired"),
    ]
    .into_iter()
    .enumerate()
    {
        fields.insert(a, ((actor >> bit) & 1).into());
        fields.insert(p, ((partner >> bit) & 1).into());
    }
    Some(fields)
}

fn lacp_state(data: &[u8], kind: u8) -> Option<(u8, &[u8])> {
    let (block, rest) = data.split_first_chunk::<20>()?;
    let [actual, 20, .., state, _, _, _] = *block else {
        return None;
    };
    (actual == kind).then_some((state, rest))
}

fn isl(bytes: &[u8]) -> Option<Fields> {
    let (header, body) = bytes.split_first_chunk::<26>()?;
    let media_user = *header.get(5)?;
    if media_user >> 4 != 0 || header.get(14..20)? != [170, 170, 3, 0, 0, 12] {
        return None;
    }
    let length = isl_inner_length(header, body)?;
    Some(Fields::from([
        ("isl.inner_length", length.into()),
        ("isl.user", media_user.into()),
        ("isl.bpdu", u64::from(header.get(21)? & 1)),
    ]))
}

fn isl_inner_length(header: &[u8; 26], body: &[u8]) -> Option<u16> {
    // The length includes the ISL suffix and the encapsulated Ethernet FCS
    let length = u16::from_be_bytes(header.get(12..14)?.try_into().ok()?).checked_sub(12)?;
    if !(64..=24575).contains(&length) {
        return None;
    }
    let inner = body.get(..usize::from(length))?;
    l2_core::decode(inner.get(..inner.len() - 4)?).ok()?;
    Some(length)
}

fn internet(kind: u16, data: &[u8]) -> Option<Fields> {
    let header = passive::ip_header_from_payload(kind, data)?;
    if header.fragmented {
        return None;
    }
    // Exclude link padding even when it would complete a truncated option
    let body = data.get(header.header_len..header.total_len)?;
    match (kind, header.protocol) {
        (0x0800, 2) => membership::Family::Igmp.parse(body),
        (0x86dd, 58) => match body {
            [133..=137, 0, ..] => neighbor::parse(body),
            [130..=132 | 143, 0, ..] => membership::Family::Mld.parse(body),
            _ => None,
        },
        (_, 17) => dhcp::parse(kind, body),
        _ => None,
    }
}

fn number(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

// Aggregate repeated timers independently of option order and identity
fn minimum(fields: &mut Fields, key: &'static str, value: u32) {
    let value = u64::from(value);
    fields
        .entry(key)
        .and_modify(|old| *old = (*old).min(value))
        .or_insert(value);
}
