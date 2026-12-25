//! Structural checks for advertisement capabilities and operation fields

use super::Bin;
use wifi_codecs::{ElementKind as Kind, InformationElement};

impl Bin {
    pub(super) fn phy(&mut self, elements: &[InformationElement<'_>]) {
        self.legacy_capabilities(elements);
        let widths = self.unique(elements, Kind::HeCapabilities).and_then(|he| {
            let widths = he_widths(he.bytes());
            if let Some(bits) = widths {
                self.declare("he");
                if bits & 8 != 0 {
                    self.declare("he_160mhz");
                }
            } else {
                self.count("invalid_elements");
            }
            widths
        });
        if let Some(eht) = self.unique(elements, Kind::EhtCapabilities) {
            if let Some(wide) = widths.and_then(|bits| eht_width(eht.bytes(), bits)) {
                self.declare("eht");
                if wide {
                    self.declare("eht_320mhz");
                }
            } else {
                self.count("invalid_elements");
            }
        }
        if let Some(he) = self.unique(elements, Kind::HeOperation) {
            self.he_operation(he.bytes());
        }
        if let Some(eht) = self.unique(elements, Kind::EhtOperation) {
            self.eht_operation(eht.bytes());
        }
    }

    fn legacy_capabilities(&mut self, elements: &[InformationElement<'_>]) {
        // Count repeated fixed-size declarations at most once per advertisement
        for (kind, size, label) in [
            (Kind::HtCapabilities, 26, "ht"),
            (Kind::VhtCapabilities, 12, "vht"),
        ] {
            let mut found = false;
            for element in elements.iter().filter(|e| e.kind() == kind) {
                if element.bytes().len() == size {
                    found = true;
                } else {
                    self.count("invalid_elements");
                }
            }
            if found {
                self.declare(label);
            }
        }
    }

    fn he_operation(&mut self, bytes: &[u8]) {
        // Optional VHT and co-hosted BSS fields precede the 6 GHz block
        let [36, _, flags, band, _, _, _, tail @ ..] = bytes else {
            return self.count("invalid_elements");
        };
        let skip = 3 * usize::from(flags & 0x40 != 0) + usize::from(flags & 0x80 != 0);
        match (band & 2 != 0, tail.get(skip..)) {
            (false, Some([])) => (),
            (true, Some([primary @ 1..=233, _, _, _, _])) => {
                self.measure("he_6ghz_channel", u16::from(*primary));
            }
            _ => return self.count("invalid_elements"),
        }
        self.declare("he_operation");
    }

    fn eht_operation(&mut self, bytes: &[u8]) {
        let [106, flags, _, _, _, _, tail @ ..] = bytes else {
            return self.count("invalid_elements");
        };
        // The disabled subchannel bitmap requires operation information
        match (flags & 3, tail) {
            (0, []) => (),
            (1, [control, _, _]) | (3, [control, _, _, _, _]) if control & 7 <= 4 => {
                self.declare(match control & 7 {
                    0 => "eht_width_20mhz",
                    1 => "eht_width_40mhz",
                    2 => "eht_width_80mhz",
                    3 => "eht_width_160mhz",
                    _ => "eht_width_320mhz",
                });
            }
            _ => return self.count("invalid_elements"),
        }
        self.declare("eht_operation");
    }
}

fn he_widths(bytes: &[u8]) -> Option<u8> {
    // Extension ID, six MAC and eleven PHY octets, then four bytes per MCS map
    let widths = *bytes.get(7)?;
    let maps = 1 + usize::from(widths & 8 != 0) + usize::from(widths & 16 != 0);
    let tail = bytes.get(18 + 4 * maps..)?;
    if bytes.get(13)? & 0x80 == 0 {
        return tail.is_empty().then_some(widths);
    }
    let header = *tail.first()?;
    ppe_fits(tail, 7, header & 7, u16::from(header & 0x78)).then_some(widths)
}

fn eht_width(bytes: &[u8], he: u8) -> Option<bool> {
    // Per IEEE 802.11be §9.4.2.313.4, APs always carry the <=80 MHz map plus optional 160 MHz (HE bits 3/4) and 320 MHz maps
    let wide = bytes.get(3)? & 2 != 0;
    let maps = 1 + usize::from(he & 0x18 != 0) + usize::from(wide);
    let tail = bytes.get(12 + 3 * maps..)?;
    if bytes.get(8)? & 8 == 0 {
        return tail.is_empty().then_some(wide);
    }
    let [low, high, ..] = tail else {
        return None;
    };
    ppe_fits(tail, 9, low & 15, u16::from_le_bytes([*low, *high]) & 0x1f0).then_some(wide)
}

fn ppe_fits(tail: &[u8], header: u32, nss_minus_one: u8, ru_mask: u16) -> bool {
    // Each indicated resource unit has two three-bit thresholds per stream
    let bits = header + 6 * (1 + u32::from(nss_minus_one)) * ru_mask.count_ones();
    usize::try_from(bits.div_ceil(8)) == Ok(tail.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eht_capabilities(wide_320: bool, maps: usize) -> Vec<u8> {
        let mut bytes = vec![0_u8; 12 + 3 * maps];
        if let Some(slot) = bytes.first_mut() {
            *slot = 108;
        }
        if wide_320 && let Some(slot) = bytes.get_mut(3) {
            *slot = 2;
        }
        bytes
    }

    #[test]
    fn eht_width_counts_maps_for_dual_band_and_multi_bw_aps() {
        // Dual-band AP advertising 40 MHz in 2.4 GHz (he & 2), 160 MHz (he & 8), and 320 MHz (wide) => 3 maps
        let three_maps = eht_capabilities(true, 3);
        assert_eq!(eht_width(&three_maps, 2 | 4 | 8), Some(true));
        // 160 MHz AP without HE 80 MHz bit set still carries <=80 MHz + 160 MHz => 2 maps
        let two_maps = eht_capabilities(false, 2);
        assert_eq!(eht_width(&two_maps, 8), Some(false));
        assert_eq!(eht_width(&two_maps, 16), Some(false));
        // 20/40/80 MHz AP carries 1 map
        let one_map = eht_capabilities(false, 1);
        assert_eq!(eht_width(&one_map, 2), Some(false));
        assert_eq!(eht_width(&one_map, 0), Some(false));
    }
}
