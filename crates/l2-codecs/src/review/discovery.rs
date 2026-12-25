//! Allowlisted extension fields from validated discovery messages

mod ieee;

use super::Fields;
use crate::{MAX_CDP_BYTES, Validity, decode_lldp, passive::bytes::read_be16_tlv};

#[derive(Default)]
struct Diagnostics {
    seen: u32,
    inventory: u32,
    duplicates: u64,
    invalid: u64,
    unknown: u64,
}

impl Diagnostics {
    // Only fixed singleton types below 32 reach this point. A malformed copy
    // also makes a later well-formed value ambiguous, regardless of order
    const fn observe(&mut self, kind: u16, valid: bool) -> bool {
        let bit = 1_u32 << kind;
        if !valid {
            self.invalid += 1;
        }
        if self.seen & bit != 0 {
            self.duplicates += 1;
            return false;
        }
        self.seen |= bit;
        true
    }

    fn unique<T>(&mut self, kind: u16, value: Option<T>) -> Option<T> {
        if self.observe(kind, value.is_some()) {
            value
        } else {
            None
        }
    }

    const fn inventory_item(&mut self, kind: u16, valid: bool) {
        // Count each type with at least one valid entry, independent of order
        self.observe(kind, valid);
        if valid {
            self.inventory |= 1_u32 << kind;
        }
    }
}

fn counts<const N: usize>(fields: &mut Fields, values: [(&'static str, u64); N]) {
    fields.extend(values.into_iter().filter(|&(_, count)| count > 0));
}

#[derive(Default)]
struct Med {
    diagnostics: Diagnostics,
    capabilities: Option<[u8; 3]>,
    power: Option<[u8; 3]>,
    policies: u64,
    tagged: u64,
    unknown: u64,
    max_priority: u8,
    max_dscp: u8,
    location: bool,
}

impl Med {
    fn record(&mut self, kind: u8, value: &[u8]) {
        let diag = &mut self.diagnostics;
        match kind {
            1 => self.capabilities = diag.unique(1, value.try_into().ok()),
            // Policies can repeat by application and locations by format
            2 => self.policy(value),
            3 if matches!(value, [1..=3, _, ..]) => self.location = true,
            4 => self.power = diag.unique(4, value.try_into().ok()),
            5..=11 => diag.inventory_item(kind.into(), (1..=32).contains(&value.len())),
            3 => diag.invalid += 1,
            _ => diag.unknown += 1,
        }
    }

    fn policy(&mut self, value: &[u8]) {
        let [_, flags, hi, lo] = value else {
            self.diagnostics.invalid += 1;
            return;
        };
        self.policies += 1;
        // An unknown policy supplies no usable tagging or QoS information
        if flags & 0x80 != 0 {
            self.unknown += 1;
            return;
        }
        self.tagged += u64::from((flags >> 6) & 1);
        self.max_priority = self.max_priority.max(((hi & 1) << 2) | (lo >> 6));
        self.max_dscp = self.max_dscp.max(lo & 63);
    }

    fn fields(self) -> Fields {
        let mut result = Fields::new();
        if let Some([a, b, class]) = self.capabilities {
            result.insert("lldp_med.capabilities", u16::from_be_bytes([a, b]).into());
            result.insert("lldp_med.device_class", class.into());
        }
        if let Some([flags, a, b]) = self.power {
            // MED advertises power in tenths of a watt
            result.extend([
                (
                    "lldp_med.power_mw",
                    u64::from(u16::from_be_bytes([a, b])) * 100,
                ),
                ("lldp_med.power_type", (flags >> 6).into()),
                ("lldp_med.power_source", ((flags >> 4) & 3).into()),
                ("lldp_med.power_priority", (flags & 15).into()),
            ]);
        }
        if self.policies > self.unknown {
            result.insert("lldp_med.max_priority", self.max_priority.into());
            result.insert("lldp_med.max_dscp", self.max_dscp.into());
        }
        if self.location {
            result.insert("lldp_med.location_present", 1);
        }
        counts(
            &mut result,
            [
                ("lldp_med.tagged_policy_count", self.tagged),
                ("lldp_med.unknown_policy_count", self.unknown),
                ("lldp_med.policy_count", self.policies),
                (
                    "lldp_med.inventory_count",
                    self.diagnostics.inventory.count_ones().into(),
                ),
                ("lldp_med.duplicate_count", self.diagnostics.duplicates),
                ("lldp_med.unknown_count", self.diagnostics.unknown),
                ("lldp_med.invalid_count", self.diagnostics.invalid),
            ],
        );
        result
    }
}

pub(super) fn lldp(data: &[u8]) -> Option<Fields> {
    let frame = decode_lldp(data).ok()?;
    if frame.validity != Validity::Valid {
        return None;
    }
    let mut summary = Med::default();
    let mut ieee = ieee::Extensions::default();
    for item in frame.tlvs {
        if item.kind != 127 {
            continue;
        }
        match item.value {
            [0, 18, 187, kind, value @ ..] => summary.record(*kind, value),
            [0, 128, 194, kind, value @ ..] => ieee.bridge(*kind, value),
            [0, 18, 15, kind, value @ ..] => ieee.ethernet(*kind, value),
            _ => (),
        }
    }
    let mut fields = summary.fields();
    ieee.project(&mut fields);
    Some(fields)
}

#[derive(Default)]
struct Cdp {
    diagnostics: Diagnostics,
    extensions: Fields,
}

impl Cdp {
    fn record(&mut self, kind: u16, value: &[u8]) {
        // Ignore recognized opaque fields, including addresses and VTP domain
        match kind {
            1..=3 | 7..=9 | 14 | 15 | 18..=22 | 24 | 27 | 29 | 31 => (),
            5 | 6 => self.diagnostics.inventory_item(kind, !value.is_empty()),
            16 => self.scalar(
                kind,
                "cdp.power_mw",
                value.try_into().ok().map(u16::from_be_bytes).map(u64::from),
            ),
            25 => self.scalar(kind, "cdp.power_requested_count", power_count(value)),
            26 => self.scalar(kind, "cdp.power_available_count", power_count(value)),
            _ => self.link_extension(kind, value),
        }
    }

    fn link_extension(&mut self, kind: u16, value: &[u8]) {
        match kind {
            4 => self.scalar(kind, "cdp.capabilities", word(value)),
            10 => self.scalar(
                kind,
                "cdp.native_vlan_present",
                (value.len() == 2).then_some(1),
            ),
            11 => {
                let duplex = match value {
                    [v @ 0..=1] => Some(u64::from(*v)),
                    _ => None,
                };
                self.scalar(kind, "cdp.duplex", duplex);
            }
            17 => self.scalar(kind, "cdp.mtu", word(value)),
            23 => self.scalar(
                kind,
                "cdp.location_present",
                (value.len() >= 2).then_some(1),
            ),
            _ => self.diagnostics.unknown += 1,
        }
    }

    fn scalar(&mut self, kind: u16, key: &'static str, scalar: Option<u64>) {
        if let Some(number) = self.diagnostics.unique(kind, scalar) {
            self.extensions.insert(key, number);
        } else {
            self.extensions.remove(key);
        }
    }
}

fn word(value: &[u8]) -> Option<u64> {
    Some(u32::from_be_bytes(value.try_into().ok()?).into())
}

fn power_count(value: &[u8]) -> Option<u64> {
    // Skip request and management IDs before counting whole power levels
    let (_, levels) = value.split_first_chunk::<4>()?;
    let (words, tail) = levels.as_chunks::<4>();
    tail.is_empty().then_some(words.len() as u64)
}

pub(super) fn cdp(data: &[u8]) -> Option<Fields> {
    if data.len() > MAX_CDP_BYTES {
        return None;
    }
    let (&[version @ (1 | 2), hold, _, _], mut rest) = data.split_first_chunk::<4>()? else {
        return None;
    };
    if !crate::checksum::verify_cdp_checksum(data) {
        return None;
    }
    // Validate identity uniqueness and project review fields in one TLV pass
    let max_tlvs = (MAX_CDP_BYTES / 4) as u64;
    let mut summary = Cdp::default();
    let mut count = 0_u64;
    let mut device_seen = false;
    let mut port_seen = false;
    while !rest.is_empty() {
        if count >= max_tlvs {
            return None;
        }
        let (kind, value, next) = read_be16_tlv(rest)?;
        match kind {
            1 if !device_seen && !value.is_empty() => device_seen = true,
            3 if !port_seen && !value.is_empty() => port_seen = true,
            1 | 3 => return None,
            _ => {}
        }
        summary.record(kind, value);
        count += 1;
        rest = next;
    }
    if !device_seen || !port_seen {
        return None;
    }
    let mut result = summary.extensions;
    result.extend([
        ("cdp.version", u64::from(version)),
        ("cdp.hold_seconds", hold.into()),
    ]);
    counts(
        &mut result,
        [
            ("cdp.tlv_count", count),
            (
                "cdp.inventory_count",
                summary.diagnostics.inventory.count_ones().into(),
            ),
            ("cdp.duplicate_count", summary.diagnostics.duplicates),
            ("cdp.invalid_count", summary.diagnostics.invalid),
            ("cdp.unknown_count", summary.diagnostics.unknown),
        ],
    );
    Some(result)
}
