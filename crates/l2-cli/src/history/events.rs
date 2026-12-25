//! Only validated observations contribute lifecycle events and timing samples

use super::{
    Recorder,
    timing::{Key, Scope},
};
use l2_capture::CapturedFrame;
use l2_codecs::passive::{
    self, FingerprintStatus as Status, Protocol, RedundancyVersion as Version,
};
use l2_core::{EthernetFrame, FrameField};

pub(super) struct Observation<'a, 'f> {
    pub protocol: Protocol,
    pub status: Status,
    scope: Scope,
    frame: &'f EthernetFrame<'a>,
    version: Option<Version>,
    dhcp_udp: Option<(&'a [u8], passive::NetworkAddress)>,
}

pub(super) fn classify<'a, 'f>(
    packet: &CapturedFrame,
    frame: &'f EthernetFrame<'a>,
    recorder: &mut Recorder<'_>,
    tree_decoded: bool,
    lldp: Option<&l2_codecs::LldpFrame<'_>>,
) -> Option<Observation<'a, 'f>> {
    if let Ok(depth) = u16::try_from(frame.vlan_tags.len()) {
        recorder.sample("ethernet.vlan_count", depth);
    }
    let (protocol, mut status) = fingerprint(frame, recorder, tree_decoded, lldp)?;
    let version = match (protocol, frame.field) {
        (Protocol::Hsrp | Protocol::Vrrp, FrameField::EtherType(kind)) => {
            passive::redundancy_version(kind, frame.payload)
        }
        _ => None,
    };
    let mut dhcp_udp = None;
    if protocol == Protocol::Dhcpv6 && status == Status::Observed {
        let ip = passive::ip_packet(frame)?;
        let body = ip.transport?.payload;
        status = match body {
            [1..=11, _, _, _, options @ ..] => {
                if dhcpv6_options_bounded(options) {
                    dhcp_udp = Some((body, ip.destination));
                    Status::Observed
                } else {
                    Status::Malformed
                }
            }
            [1..=11, ..] | [] => Status::Truncated,
            _ => Status::Unsupported,
        };
    }
    Some(Observation {
        protocol,
        status,
        scope: Scope::new(packet.metadata().interface(), &frame.vlan_tags),
        frame,
        version,
        dhcp_udp,
    })
}

fn fingerprint(
    frame: &EthernetFrame<'_>,
    recorder: &mut Recorder<'_>,
    tree_decoded: bool,
    lldp: Option<&l2_codecs::LldpFrame<'_>>,
) -> Option<(Protocol, Status)> {
    Some(match frame.field {
        FrameField::EtherType(0x88cc) => (
            Protocol::Lldp,
            match lldp {
                Some(value) if value.validity == l2_codecs::Validity::Valid => {
                    if let Some(ttl) = value.ttl_seconds() {
                        recorder.sample("lldp.ttl_seconds", ttl);
                    }
                    Status::Observed
                }
                _ => Status::Malformed,
            },
        ),
        FrameField::Length(_) if frame.payload.starts_with(&[66, 66, 3]) => (
            Protocol::Stp,
            // The shared projection handles MSTP in addition to classic and rapid BPDUs
            if tree_decoded {
                Status::Observed
            } else {
                Status::Malformed
            },
        ),
        _ => {
            let fingerprint = passive::fingerprint(frame)?;
            (fingerprint.protocol, fingerprint.status)
        }
    })
}

// Reject truncated option headers or lengths extending past the UDP payload before recording events
fn dhcpv6_options_bounded(mut data: &[u8]) -> bool {
    while !data.is_empty() {
        let Some((&[_, _, hi, lo], tail)) = data.split_first_chunk::<4>() else {
            return false;
        };
        let Some(rest) = tail.get(usize::from(u16::from_be_bytes([hi, lo]))..) else {
            return false;
        };
        data = rest;
    }
    true
}

impl Observation<'_, '_> {
    pub(super) fn record(self, summary: &mut Recorder<'_>, time: Option<i128>, eap_decoded: bool) {
        match self.protocol {
            Protocol::Dhcp | Protocol::Dhcpv6 => {
                if let Some((body, destination)) = self.dhcp_udp.or_else(|| {
                    let ip = passive::ip_packet(self.frame)?;
                    Some((ip.transport?.payload, ip.destination))
                }) {
                    self.dhcp(summary, body, destination, time);
                }
            }
            Protocol::Hsrp | Protocol::Vrrp => self.advertisement(summary, time),
            Protocol::Ipv6Nd | Protocol::Ipv6Ra | Protocol::Mld | Protocol::Igmp => {
                if let Some(header) = passive::ip_header(self.frame)
                    && let Some(kind) = self.frame.payload.get(header.header_len)
                {
                    multicast(summary, self.protocol, *kind);
                }
            }
            Protocol::Eapol if eap_decoded => {
                link(summary, self.protocol, self.frame.payload);
                summary
                    .totals
                    .authentication
                    .observe(self.scope, self.frame, time);
            }
            _ => link(summary, self.protocol, self.frame.payload),
        }
    }

    fn advertisement(self, summary: &mut Recorder<'_>, time: Option<i128>) {
        let Some(version) = self.version else { return };
        let Some(header) = passive::ip_header(self.frame) else {
            return;
        };
        let Some(body) = self.frame.payload.get(header.header_len..header.total_len) else {
            return;
        };
        let name = match version {
            Version::HsrpV1 => "hsrp_v1",
            Version::HsrpV2 => "hsrp_v2",
            Version::VrrpV2 => "vrrp_v2",
            Version::VrrpV3 => "vrrp_v3",
        };
        summary.count(name);
        if let FrameField::EtherType(kind) = self.frame.field
            && let Some(valid) = passive::payload_checksum(kind, self.frame.payload)
        {
            summary.count(match (self.protocol, valid) {
                (Protocol::Hsrp, true) => "hsrp_checksum_valid",
                (Protocol::Hsrp, false) => "hsrp_checksum_invalid",
                (_, true) => "vrrp_checksum_valid",
                (_, false) => "vrrp_checksum_invalid",
            });
        }
        let Some((group, state)) = periodic_group(version, body) else {
            return;
        };
        let key = Key::Advertisement(self.scope, header.source, group);
        if summary
            .totals
            .intervals
            .advertisement(name, key, state, time)
        {
            summary.count("hsrp_state_change");
        }
    }

    fn dhcp(
        self,
        summary: &mut Recorder<'_>,
        body: &[u8],
        destination: passive::NetworkAddress,
        time: Option<i128>,
    ) {
        let Some((kind, key)) = transaction(self.protocol, self.scope, body) else {
            return;
        };
        summary
            .totals
            .dhcp
            .observe(key, kind, body, destination, time);
        let stages = if self.protocol == Protocol::Dhcp {
            V4_STAGES
        } else {
            V6_STAGES
        };
        let &(event, stage) = stages
            .get(usize::from(kind))
            .unwrap_or(&("dhcp_other", Stage::Count));
        summary.count(event);
        match stage {
            Stage::Start => summary.totals.intervals.start(event, key, time),
            Stage::End(start, metric) => summary.totals.intervals.finish(start, metric, key, time),
            Stage::Count => {}
        }
    }
}

#[derive(Clone, Copy)]
enum Stage {
    Start,
    // Pending event and output metric are distinct because both ACK and NAK close a request
    End(&'static str, &'static str),
    Count,
}

// Indexed by the wire message type. Zero is reserved and never classified as observed
const V4_STAGES: &[(&str, Stage)] = &[
    ("dhcp_other", Stage::Count),
    ("dhcp_discover", Stage::Start),
    ("dhcp_offer", Stage::End("dhcp_discover", "discover_offer")),
    ("dhcp_request", Stage::Start),
    ("dhcp_decline", Stage::Count),
    ("dhcp_ack", Stage::End("dhcp_request", "request_ack")),
    ("dhcp_nak", Stage::End("dhcp_request", "request_nak")),
    ("dhcp_release", Stage::Count),
    ("dhcp_inform", Stage::Count),
];

const V6_STAGES: &[(&str, Stage)] = &[
    ("dhcpv6_other", Stage::Count),
    ("dhcpv6_solicit", Stage::Start),
    (
        "dhcpv6_advertise",
        Stage::End("dhcpv6_solicit", "solicit_advertise"),
    ),
    ("dhcpv6_request", Stage::Start),
    ("dhcpv6_confirm", Stage::Count),
    ("dhcpv6_renew", Stage::Count),
    ("dhcpv6_rebind", Stage::Count),
    (
        "dhcpv6_reply",
        Stage::End("dhcpv6_request", "request_reply"),
    ),
    ("dhcpv6_release", Stage::Count),
    ("dhcpv6_decline", Stage::Count),
    ("dhcpv6_reconfigure", Stage::Count),
    ("dhcpv6_information_request", Stage::Count),
];

// The DHCP classifier has already checked cookie, option bounds, uniqueness and terminator
fn transaction(protocol: Protocol, scope: Scope, body: &[u8]) -> Option<(u8, Key)> {
    if protocol == Protocol::Dhcpv6 {
        let [kind, a, b, c, ..] = *body else {
            return None;
        };
        return Some((kind, Key::V6(scope, [a, b, c])));
    }
    let xid = body.get(4..8)?.try_into().ok()?;
    let hardware = body.get(28..44)?.try_into().ok()?;
    Some((
        passive::dhcp_message_type(body)?,
        Key::V4(scope, xid, hardware),
    ))
}

// Only hello packets define periodic HSRP intervals. Skip the bounded UDP header
fn periodic_group(version: Version, body: &[u8]) -> Option<(u16, Option<u8>)> {
    match version {
        Version::HsrpV1 => {
            let hello = l2_codecs::decode_hsrp_v1(body.get(8..)?).ok()?;
            (hello.opcode == 0).then_some((hello.group, Some(hello.state)))
        }
        Version::HsrpV2 => {
            let hello = l2_codecs::decode_hsrp_v2(body.get(8..)?).ok()?;
            (hello.opcode == 0).then_some((hello.group, Some(hello.state)))
        }
        Version::VrrpV2 | Version::VrrpV3 => Some((u16::from(*body.get(1)?), None)),
    }
}

fn multicast(summary: &mut Recorder<'_>, protocol: Protocol, kind: u8) {
    let name = match (protocol, kind) {
        (Protocol::Igmp, 17) => "igmp_query",
        (Protocol::Igmp, 23) => "igmp_leave",
        (Protocol::Igmp, _) => "igmp_report",
        (Protocol::Mld, 130) => "mld_query",
        (Protocol::Mld, 132) => "mld_done",
        (Protocol::Mld, _) => "mld_report",
        (_, 133) => "router_solicitation",
        (_, 134) => "router_advertisement",
        (_, 135) => "neighbor_solicitation",
        (_, 136) => "neighbor_advertisement",
        (_, 137) => "redirect",
        _ => return,
    };
    summary.count(name);
}

fn link(summary: &mut Recorder<'_>, protocol: Protocol, body: &[u8]) {
    let name = match (protocol, body) {
        (Protocol::Eapol, [_, 0, ..]) => "eapol_packet",
        (Protocol::Eapol, [_, 1, ..]) => "eapol_start",
        (Protocol::Eapol, [_, 2, ..]) => "eapol_logoff",
        (Protocol::Eapol, [_, 3, ..]) => "eapol_key",
        (Protocol::Eapol, [_, 4, ..]) => "eapol_alert",
        (Protocol::Mka, _) => "mka",
        (Protocol::Macsec, [flags, ..]) if flags & 8 != 0 => "macsec_encrypted",
        (Protocol::Macsec, _) => "macsec_clear",
        _ => return,
    };
    summary.count(name);
}
