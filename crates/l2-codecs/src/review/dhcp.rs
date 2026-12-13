//! DHCP timers and option counts within complete UDP datagrams

use super::Fields;

pub(super) fn parse(kind: u16, body: &[u8]) -> Option<Fields> {
    let (&[a, b, c, d, hi, lo, _, _], payload) = body.split_first_chunk::<8>()?;
    if usize::from(u16::from_be_bytes([hi, lo])) != body.len() {
        return None;
    }
    match (kind, u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])) {
        (0x0800, 67, 68) | (0x0800, 68, 67) => v4(payload),
        (0x86dd, 546, 547) | (0x86dd, 547, 546) => v6(payload),
        _ => None,
    }
}

fn v4(data: &[u8]) -> Option<Fields> {
    let mut fields = Fields::new();
    let mut valid = true;
    let (kind, count) = crate::passive::dhcp::walk_v4(data, |code, value| {
        valid = valid && project_v4(&mut fields, code, value).is_some();
    })
    .ok()?;
    fields.insert("dhcp.message_type", kind.into());
    fields.insert("dhcp.option_count", count.into());
    valid.then_some(fields)
}

// Only singleton options with a known scalar representation are retained
fn project_v4(fields: &mut Fields, code: u8, value: &[u8]) -> Option<()> {
    let (key, value) = match code {
        51 => ("dhcp.lease_seconds", super::number(value)?),
        58 => ("dhcp.renewal_seconds", super::number(value)?),
        59 => ("dhcp.rebinding_seconds", super::number(value)?),
        // Overloaded file and server name areas require a separate option walk
        52 => return None,
        82 => ("dhcp.relay_suboption_count", relay_count(value)?),
        _ => return Some(()),
    };
    fields.insert(key, value.into()).is_none().then_some(())
}

fn relay_count(mut data: &[u8]) -> Option<u32> {
    let mut count = 0;
    while !data.is_empty() {
        let (&[_, len], tail) = data.split_first_chunk::<2>()?;
        data = tail.get(usize::from(len)..)?;
        count += 1;
    }
    Some(count)
}

fn v6(data: &[u8]) -> Option<Fields> {
    use crate::passive::dhcp::{Dhcpv6Container as Container, walk_v6};

    // Relay messages use a different header and are outside this projection
    let (&[kind @ 1..=11, _, _, _], options) = data.split_first_chunk::<4>()? else {
        return None;
    };
    let mut fields = Fields::from([("dhcpv6.message_type", kind.into())]);
    let (top, nested) = walk_v6(options, |parent, code, value| match (parent, code) {
        (Container::Message, 32) => fields
            .insert(
                "dhcpv6.information_refresh_seconds",
                super::number(value)?.into(),
            )
            .is_none()
            .then_some(()),
        (Container::Message, 3 | 25) => {
            let t1 = super::number(value.get(4..8)?)?;
            let t2 = super::number(value.get(8..12)?)?;
            if t2 != 0 && t1 > t2 {
                return None;
            }
            super::minimum(&mut fields, "dhcpv6.min_t1_seconds", t1);
            super::minimum(&mut fields, "dhcpv6.min_t2_seconds", t2);
            Some(())
        }
        (Container::Addresses, 5) => lease(&mut fields, value.get(16..24)?, &[]),
        (Container::Prefixes, 26) => lease(&mut fields, value.get(..8)?, value.get(8..25)?),
        _ => Some(()),
    })?;
    fields.extend([
        ("dhcpv6.option_count", top),
        ("dhcpv6.nested_option_count", nested),
    ]);
    Some(fields)
}

fn lease(fields: &mut Fields, lifetimes: &[u8], prefix: &[u8]) -> Option<()> {
    let preferred = super::number(lifetimes.get(..4)?)?;
    let valid = super::number(lifetimes.get(4..8)?)?;
    if preferred > valid || matches!(prefix, [129..=255, ..]) {
        return None;
    }
    super::minimum(fields, "dhcpv6.min_preferred_lifetime_seconds", preferred);
    super::minimum(fields, "dhcpv6.min_valid_lifetime_seconds", valid);
    Some(())
}
