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
    let mut rest = data.get(236..)?.strip_prefix(&[99, 130, 83, 99])?;
    let mut fields = Fields::new();
    let mut count = 0;
    for _ in 0..128 {
        let (&code, tail) = rest.split_first()?;
        rest = tail;
        match code {
            0 => continue,
            255 => {
                fields.get("dhcp.message_type")?;
                fields.insert("dhcp.option_count", count);
                return Some(fields);
            }
            _ => (),
        }
        let (&len, tail) = rest.split_first()?;
        let (value, next) = tail.split_at_checked(usize::from(len))?;
        rest = next;
        count += 1;
        project_v4(&mut fields, code, value)?;
    }
    None
}

// Only singleton options with a known scalar representation are retained
fn project_v4(fields: &mut Fields, code: u8, value: &[u8]) -> Option<()> {
    let (key, value) = match code {
        53 => {
            let &[kind @ 1..=18] = value else { return None };
            ("dhcp.message_type", u32::from(kind))
        }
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
    // Relay messages use a different header and are outside this projection
    let (&[kind @ 1..=11, _, _, _], options) = data.split_first_chunk::<4>()? else {
        return None;
    };
    let mut summary = Options {
        fields: Fields::from([("dhcpv6.message_type", kind.into())]),
        top: 0,
        nested: 0,
    };
    summary.walk(Container::Message, options)?;
    summary.fields.extend([
        ("dhcpv6.option_count", summary.top),
        ("dhcpv6.nested_option_count", summary.nested),
    ]);
    Some(summary.fields)
}

#[derive(Clone, Copy)]
enum Container {
    Message,
    Addresses,
    Prefixes,
    Lease,
}

struct Options {
    fields: Fields,
    top: u64,
    nested: u64,
}

impl Options {
    // A single budget covers all siblings and levels. Only message → association
    // → lease transitions recurse, so malformed input cannot deepen the stack
    fn walk(&mut self, parent: Container, mut data: &[u8]) -> Option<()> {
        while !data.is_empty() {
            if self.top + self.nested == 128 {
                return None;
            }
            let (&[a, b, hi, lo], tail) = data.split_first_chunk::<4>()?;
            let (value, rest) = tail.split_at_checked(usize::from(u16::from_be_bytes([hi, lo])))?;
            if matches!(parent, Container::Message) {
                self.top += 1;
            } else {
                self.nested += 1;
            }
            self.option(parent, u16::from_be_bytes([a, b]), value)?;
            data = rest;
        }
        Some(())
    }

    fn option(&mut self, parent: Container, code: u16, value: &[u8]) -> Option<()> {
        match (parent, code) {
            (Container::Message, 32) => {
                let seconds = super::number(value)?;
                self.fields
                    .insert("dhcpv6.information_refresh_seconds", seconds.into())
                    .is_none()
                    .then_some(())
            }
            (Container::Message, 3) => self.association(Container::Addresses, value),
            (Container::Message, 25) => self.association(Container::Prefixes, value),
            (Container::Message, 4) => self.walk(Container::Addresses, value.get(4..)?),
            (Container::Addresses, 5) => self.lease(value.get(16..)?, 0),
            (Container::Prefixes, 26) => self.lease(value, 17),
            (_, 0 | 3..=5 | 25 | 26) => None,
            _ => Some(()),
        }
    }

    fn association(&mut self, kind: Container, data: &[u8]) -> Option<()> {
        let t1 = super::number(data.get(4..8)?)?;
        let t2 = super::number(data.get(8..12)?)?;
        if t2 != 0 && t1 > t2 {
            return None;
        }
        super::minimum(&mut self.fields, "dhcpv6.min_t1_seconds", t1);
        super::minimum(&mut self.fields, "dhcpv6.min_t2_seconds", t2);
        self.walk(kind, data.get(12..)?)
    }

    fn lease(&mut self, data: &[u8], prefix_bytes: usize) -> Option<()> {
        let preferred = super::number(data.get(..4)?)?;
        let valid = super::number(data.get(4..8)?)?;
        let (prefix, options) = data.get(8..)?.split_at_checked(prefix_bytes)?;
        if preferred > valid || matches!(prefix, [129..=255, ..]) {
            return None;
        }
        super::minimum(
            &mut self.fields,
            "dhcpv6.min_preferred_lifetime_seconds",
            preferred,
        );
        super::minimum(&mut self.fields, "dhcpv6.min_valid_lifetime_seconds", valid);
        self.walk(Container::Lease, options)
    }
}
