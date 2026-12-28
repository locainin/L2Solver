use super::{
    ArpBindingChange, ForensicReport, TrailingData, TrailingProtocol,
    arp::{ArpKey, BindingKey, BindingState},
    communications::CommunicationKey,
    dns::DnsTracker,
    model::ScopeKey,
};
use crate::{ResourceLimit, ResourceLimitStatus};
use l2_capture::CapturedFrame;
use l2_core::{EthernetFrame, FrameField};
use l2_discovery::{
    IpPacket, NetworkAddress, arp_packet, dns, ip_packet_from_payload, link::NetworkEnvelope,
};
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub(super) struct PacketCount {
    pub frames: u64,
    pub packet: u64,
}

#[derive(Clone, Copy)]
struct IpContext<'a, 'frame> {
    source: &'a CapturedFrame,
    ethernet: Option<&'a EthernetFrame<'frame>>,
    payload_offset: usize,
    packet: u64,
}

pub struct ForensicTracker {
    pub(super) communications: HashMap<CommunicationKey, PacketCount>,
    pub(super) arp_observations: HashMap<ArpKey, PacketCount>,
    pub(super) bindings: HashMap<BindingKey, BindingState>,
    pub(super) arp_changes: Vec<ArpBindingChange>,
    pub(super) trailing_data: Vec<TrailingData>,
    pub(super) trailer_frames_unchecked: u64,
    pub(super) dns: DnsTracker,
    pub(super) max_records: usize,
    ip_frames_seen: u64,
    ip_frames_parsed: u64,
}

impl ForensicTracker {
    #[must_use]
    pub fn new(max_records: usize, max_dns_messages: usize) -> Self {
        Self {
            communications: HashMap::new(),
            arp_observations: HashMap::new(),
            bindings: HashMap::new(),
            arp_changes: Vec::new(),
            trailing_data: Vec::new(),
            trailer_frames_unchecked: 0,
            dns: DnsTracker::new(max_dns_messages),
            max_records,
            ip_frames_seen: 0,
            ip_frames_parsed: 0,
        }
    }

    pub(super) fn retained_records(&self) -> usize {
        self.communications.len()
            + self.arp_observations.len()
            + self.arp_changes.len()
            + self.trailing_data.len()
            + self.dns.record_count()
    }

    /// Check forensic record and evidence-reference capacity only when creating a new record
    pub(super) fn try_reserve_new(
        &self,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        if status.is_reached(ResourceLimit::ForensicRecords) {
            return false;
        }
        if self.retained_records() >= self.max_records {
            status.mark(ResourceLimit::ForensicRecords);
            return false;
        }
        if !can_reference {
            status.mark(ResourceLimit::EvidenceReferences);
            return false;
        }
        true
    }

    pub fn observe(
        &mut self,
        source: &CapturedFrame,
        frame: &EthernetFrame<'_>,
        packet: u64,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        if let FrameField::EtherType(protocol @ (0x0800 | 0x86dd)) = frame.field {
            let scope = ScopeKey::from_ethernet(source.metadata(), frame);
            let context = IpContext {
                source,
                ethernet: Some(frame),
                payload_offset: 14 + frame.vlan_tags.len() * 4,
                packet,
            };
            return self.observe_ip_frame(
                scope,
                context,
                protocol,
                frame.payload,
                can_reference,
                status,
            );
        }
        let scope = ScopeKey::from_ethernet(source.metadata(), frame);
        if let Some(arp) = arp_packet(frame) {
            let mut changed = self.arp(scope, frame, arp, packet, can_reference, status);
            // The supported Ethernet/IPv4 ARP layout has exactly 28 protocol bytes
            let trailer = frame.payload.get(28..).unwrap_or_default();
            changed |= self.trailer(
                scope,
                source,
                TrailingProtocol::Arp,
                trailer,
                packet,
                can_reference,
                status,
            );
            return changed;
        }
        self.trailer(
            scope,
            source,
            TrailingProtocol::Ieee8023,
            frame.padding,
            packet,
            can_reference,
            status,
        )
    }

    /// Observe decoded network facts while reserving Ethernet-only claims for Ethernet frames
    ///
    /// Cooked frames can contribute DNS and bounded trailing-byte facts, but not
    /// Ethernet communication pairs or Ethernet-dependent ARP correlations
    pub fn observe_network(
        &mut self,
        source: &CapturedFrame,
        frame: &NetworkEnvelope<'_>,
        packet: u64,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        if let Some(ethernet) = frame.ethernet() {
            return self.observe(source, ethernet, packet, can_reference, status);
        }
        let Some(FrameField::EtherType(protocol @ (0x0800 | 0x86dd))) = frame.field() else {
            return false;
        };
        let scope = ScopeKey::from_network_frame(source.metadata(), frame);
        let context = IpContext {
            source,
            ethernet: None,
            payload_offset: frame.payload_offset(),
            packet,
        };
        self.observe_ip_frame(
            scope,
            context,
            protocol,
            frame.payload(),
            can_reference,
            status,
        )
    }

    fn observe_ip_frame(
        &mut self,
        scope: ScopeKey,
        context: IpContext<'_, '_>,
        protocol: u16,
        payload: &[u8],
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        // Coverage includes valid headers whose facts cannot be retained
        self.ip_frames_seen += 1;
        let ip = ip_packet_from_payload(protocol, payload);
        self.ip_frames_parsed += u64::from(ip.is_some());
        let dns = ip.and_then(dns::udp_message);
        if let Some(decoding) = &dns {
            self.dns.count(decoding);
        }
        let Some(ip) = ip else {
            return false;
        };
        let mut changed = false;
        if let Some(decoding) = dns {
            changed |= self.dns_observe(
                scope,
                (context.payload_offset, context.packet),
                ip,
                decoding,
                can_reference,
                status,
            );
        }
        changed | self.observe_ip(scope, context, ip, can_reference, status)
    }

    fn observe_ip(
        &mut self,
        scope: ScopeKey,
        context: IpContext<'_, '_>,
        ip: IpPacket<'_>,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        let mut changed = false;
        if let Some(frame) = context.ethernet {
            changed |= self.communication(scope, frame, ip, context.packet, can_reference, status);
            changed |= self.followup(scope, frame, ip, context.packet, can_reference, status);
        }
        changed |= self.dns_followup(scope, ip, context.packet, can_reference, status);
        if let Some(transport) = ip.transport {
            // These bytes lie inside the declared IP envelope, before any possible FCS
            let offset =
                context.payload_offset + transport.payload_offset + transport.payload.len();
            changed |= self.record_trailer(
                scope,
                TrailingProtocol::Udp,
                (offset, transport.trailing_bytes),
                context.packet,
                can_reference,
                status,
            );
        }
        let protocol = match ip.source {
            NetworkAddress::Ipv4(_) => TrailingProtocol::Ipv4,
            NetworkAddress::Ipv6(_) => TrailingProtocol::Ipv6,
        };
        changed |= self.trailer(
            scope,
            context.source,
            protocol,
            ip.trailing_bytes,
            context.packet,
            can_reference,
            status,
        );
        changed
    }

    pub(crate) const fn counters(&self) -> super::ForensicCounts {
        super::ForensicCounts {
            ip_frames_seen: self.ip_frames_seen,
            ip_frames_parsed: self.ip_frames_parsed,
            dns_candidates_seen: self.dns.candidates_seen,
            dns_messages_parsed: self.dns.messages_parsed,
        }
    }

    #[must_use]
    pub fn finish(self) -> ForensicReport {
        // Sort hashed observation maps deterministically for stable report output
        let mut communications: Vec<_> = self.communications.into_iter().collect();
        communications.sort_unstable_by_key(|(left, _)| *left);
        let mut arp_observations: Vec<_> = self.arp_observations.into_iter().collect();
        arp_observations.sort_unstable_by_key(|(left, _)| *left);
        ForensicReport {
            communications: communications
                .into_iter()
                .map(|(key, count)| key.finish(count))
                .collect(),
            arp_observations: arp_observations
                .into_iter()
                .map(|(key, count)| key.finish(count))
                .collect(),
            arp_changes: self.arp_changes,
            trailing_data: self.trailing_data,
            dns_observations: self.dns.observations,
            dns_matches: self.dns.matches,
            dns_address_uses: self.dns.uses,
            dns_candidates_seen: self.dns.candidates_seen,
            dns_messages_parsed: self.dns.messages_parsed,
            ip_frames_seen: self.ip_frames_seen,
            ip_frames_parsed: self.ip_frames_parsed,
            trailer_frames_unchecked: self.trailer_frames_unchecked,
            limitations: super::model::LIMITATIONS,
        }
    }
}
