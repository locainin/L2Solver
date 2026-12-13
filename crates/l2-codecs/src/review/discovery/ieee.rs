//! IEEE organizational TLVs use separate subtype spaces and singleton diagnostics

use super::{Diagnostics, Fields, counts};

#[derive(Default)]
pub(super) struct Extensions {
    bridge: Diagnostics,
    ethernet: Diagnostics,
    pvid: Option<()>,
    vlan_names: u64,
    bridge_aggregation: Option<u8>,
    ethernet_aggregation: Option<u8>,
    phy: Option<[u8; 5]>,
    max_frame_size: Option<[u8; 2]>,
}

impl Extensions {
    pub(super) fn bridge(&mut self, kind: u8, value: &[u8]) {
        match kind {
            1 => self.pvid = self.bridge.unique(1, (value.len() == 2).then_some(())),
            // Each VLAN may advertise a name, but neither value belongs in review
            3 => match value {
                [_, _, len @ 1..=32, name @ ..] if usize::from(*len) == name.len() => {
                    self.vlan_names += 1;
                }
                _ => self.bridge.invalid += 1,
            },
            7 => self.bridge_aggregation = self.bridge.unique(7, aggregation(value)),
            _ => self.bridge.unknown += 1,
        }
    }

    pub(super) fn ethernet(&mut self, kind: u8, value: &[u8]) {
        match kind {
            1 => self.phy = self.ethernet.unique(1, value.try_into().ok()),
            3 => self.ethernet_aggregation = self.ethernet.unique(3, aggregation(value)),
            4 => self.max_frame_size = self.ethernet.unique(4, value.try_into().ok()),
            _ => self.ethernet.unknown += 1,
        }
    }

    pub(super) fn project(self, fields: &mut Fields) {
        if self.pvid.is_some() {
            fields.insert("lldp_8021.pvid_present", 1);
        }
        if let Some([flags, _, _, hi, lo]) = self.phy {
            flags_pair(
                fields,
                flags,
                "lldp_8023.autoneg_supported",
                "lldp_8023.autoneg_enabled",
            );
            fields.insert("lldp_8023.mau_type", u16::from_be_bytes([hi, lo]).into());
        }
        if let Some(size) = self.max_frame_size {
            fields.insert("lldp_8023.max_frame_size", u16::from_be_bytes(size).into());
        }
        if let Some(flags) = self.bridge_aggregation {
            flags_pair(
                fields,
                flags,
                "lldp_8021.aggregation_capable",
                "lldp_8021.aggregation_enabled",
            );
        }
        if let Some(flags) = self.ethernet_aggregation {
            flags_pair(
                fields,
                flags,
                "lldp_8023.aggregation_capable",
                "lldp_8023.aggregation_enabled",
            );
        }
        counts(
            fields,
            [
                ("lldp_8021.vlan_name_count", self.vlan_names),
                ("lldp_8021.invalid_count", self.bridge.invalid),
                ("lldp_8021.duplicate_count", self.bridge.duplicates),
                ("lldp_8021.unknown_count", self.bridge.unknown),
                ("lldp_8023.invalid_count", self.ethernet.invalid),
                ("lldp_8023.duplicate_count", self.ethernet.duplicates),
                ("lldp_8023.unknown_count", self.ethernet.unknown),
            ],
        );
    }
}

const fn aggregation(value: &[u8]) -> Option<u8> {
    // The remaining four octets identify the aggregate port
    match value {
        [flags, _, _, _, _] => Some(*flags),
        _ => None,
    }
}

fn flags_pair(fields: &mut Fields, flags: u8, supported: &'static str, enabled: &'static str) {
    fields.insert(supported, (flags & 1).into());
    fields.insert(enabled, ((flags >> 1) & 1).into());
}
