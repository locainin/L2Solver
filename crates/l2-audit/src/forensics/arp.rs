use super::{
    ArpBindingChange, ArpObservation,
    model::ScopeKey,
    tracker::{ForensicTracker, PacketCount},
};
use crate::{ResourceLimit, ResourceLimitStatus, inventory};
use l2_core::EthernetFrame;
use l2_discovery::{ArpPacket, IpPacket, NetworkAddress};
use std::hash::{Hash, Hasher};

pub(super) type BindingKey = (ScopeKey, NetworkAddress);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ArpKey {
    scope: ScopeKey,
    source_mac: [u8; 6],
    operation: u16,
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
}

impl Hash for ArpKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // The observation key has fixed Ethernet and IPv4 widths after the scope
        self.scope.hash(state);
        state.write(&self.source_mac);
        state.write_u16(self.operation);
        state.write(&self.sender_mac);
        state.write_u32(u32::from_ne_bytes(self.sender_ip));
        state.write(&self.target_mac);
        state.write_u32(u32::from_ne_bytes(self.target_ip));
    }
}

pub(super) struct BindingState {
    mac: [u8; 6],
    packet: u64,
    pending_change: Option<usize>,
}

impl ForensicTracker {
    pub(super) fn arp(
        &mut self,
        scope: ScopeKey,
        frame: &EthernetFrame<'_>,
        arp: ArpPacket,
        packet: u64,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        let key = ArpKey {
            scope,
            source_mac: frame.source,
            operation: arp.operation,
            sender_mac: arp.sender_mac,
            sender_ip: arp.sender_ip,
            target_mac: arp.target_mac,
            target_ip: arp.target_ip,
        };
        let mut changed =
            if let Some(count) = inventory::lookup_mut(&mut self.arp_observations, &key) {
                count.frames += 1;
                false
            } else if self.try_reserve_new(can_reference, status) {
                self.arp_observations
                    .insert(key, PacketCount { frames: 1, packet });
                true
            } else {
                return false;
            };
        if arp.is_binding_claim() && scope.supports_binding_comparison() {
            changed |= self.binding(scope, arp, packet, can_reference, status);
        }
        changed
    }

    fn binding(
        &mut self,
        scope: ScopeKey,
        arp: ArpPacket,
        packet: u64,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        let key = (scope, NetworkAddress::Ipv4(arp.sender_ip));
        let pending_change = if let Some(previous) = inventory::lookup_mut(&mut self.bindings, &key)
        {
            if previous.mac == arp.sender_mac {
                return false;
            }
            let previous_mac = previous.mac;
            let previous_packet = previous.packet;
            if !self.try_reserve_new(can_reference, status) {
                return false;
            }
            let index = self.arp_changes.len();
            self.arp_changes.push(ArpBindingChange {
                scope: scope.into_scope(),
                address: key.1,
                previous_mac: inventory::mac(previous_mac),
                claimed_mac: inventory::mac(arp.sender_mac),
                previous_packet,
                packet,
                followup_packet: None,
            });
            Some(index)
        } else if status.is_reached(ResourceLimit::ForensicRecords) {
            return false;
        } else {
            // The first claim establishes an observed starting point, not a change
            None
        };
        self.bindings.insert(
            key,
            BindingState {
                mac: arp.sender_mac,
                packet,
                pending_change,
            },
        );
        true
    }

    pub(super) fn followup(
        &mut self,
        scope: ScopeKey,
        frame: &EthernetFrame<'_>,
        ip: IpPacket<'_>,
        packet: u64,
        can_reference: bool,
        status: &mut ResourceLimitStatus,
    ) -> bool {
        // A pending index always refers to an existing change in this append-only list
        if self.arp_changes.is_empty() {
            return false;
        }
        // Omitted facts stop all later correlation, so a stale claim cannot complete a chain
        if status.is_reached(ResourceLimit::ForensicRecords) {
            return false;
        }
        let Some(binding) = self.bindings.get_mut(&(scope, ip.destination)) else {
            return false;
        };
        if binding.mac != frame.destination || binding.pending_change.is_none() {
            return false;
        }
        if !can_reference {
            status.mark(ResourceLimit::EvidenceReferences);
            return false;
        }
        let Some(index) = binding.pending_change.take() else {
            return false;
        };
        let Some(change) = self.arp_changes.get_mut(index) else {
            return false;
        };
        change.followup_packet = Some(packet);
        true
    }
}

impl ArpKey {
    pub(super) fn finish(self, count: PacketCount) -> ArpObservation {
        ArpObservation {
            scope: self.scope.into_scope(),
            source_mac: inventory::mac(self.source_mac),
            operation: self.operation,
            sender_mac: inventory::mac(self.sender_mac),
            sender_address: NetworkAddress::Ipv4(self.sender_ip),
            target_mac: inventory::mac(self.target_mac),
            target_address: NetworkAddress::Ipv4(self.target_ip),
            frames: count.frames,
            packet: count.packet,
        }
    }
}
