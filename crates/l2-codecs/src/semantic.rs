//! Mandatory LLDP semantic checks

use crate::{Tlv, Validity};

/// Validate the mandatory LLDP prefix and its mandatory field shapes
pub fn validate_semantics(tlvs: &[Tlv<'_>]) -> Validity {
    // The first three TLVs are mandatory and none may appear again later
    let [chassis, port, ttl, optional @ ..] = tlvs else {
        return Validity::Invalid;
    };
    if (chassis.kind, port.kind, ttl.kind) == (1, 2, 3)
        && valid_id(chassis.value, 4, 5)
        && valid_id(port.value, 3, 4)
        && ttl.value.len() == 2
        && !optional.iter().any(|tlv| matches!(tlv.kind, 1..=3))
    {
        Validity::Valid
    } else {
        Validity::Invalid
    }
}

/// Validate an ID's subtype and subtype-specific identifier length
fn valid_id(value: &[u8], mac_subtype: u8, network_subtype: u8) -> bool {
    // 802.1AB limits the ID value to one subtype octet and 255 identifier octets
    if value.len() > 256 {
        return false;
    }

    let Some((&subtype, identifier)) = value.split_first() else {
        return false;
    };

    // Subtype zero and values above seven are reserved in the base LLDP ID TLVs
    if !(1..=7).contains(&subtype) || identifier.is_empty() {
        return false;
    }

    // MAC IDs have one exact six-octet identifier after their subtype
    if subtype == mac_subtype {
        return identifier.len() == 6;
    }

    // Network IDs contain an address-family octet and at least one address octet
    if subtype == network_subtype {
        return match identifier {
            // Address families 1 and 2 carry IPv4 and IPv6 respectively
            [1, address @ ..] => address.len() == 4,
            [2, address @ ..] => address.len() == 16,
            // Preserve unknown families if at least one address byte follows
            _ => identifier.len() >= 2,
        };
    }

    true
}
