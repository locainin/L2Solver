//! One bounded BOOTP and option walk for classification and scalar review

use super::{Fingerprint, Protocol};

const MAX_DHCP_OPTIONS: usize = 128;
const MALFORMED: Fingerprint = Fingerprint::malformed(Protocol::Dhcp);
const SHORT: Fingerprint = Fingerprint::truncated(Protocol::Dhcp);
const UNSUPPORTED: Fingerprint = Fingerprint::unsupported(Protocol::Dhcp);

pub(super) fn fingerprint(payload: &[u8]) -> Fingerprint {
    match walk_v4(payload, |_, _| {}) {
        Ok(_) => Fingerprint::observed(Protocol::Dhcp),
        Err(reason) => reason,
    }
}

/// Read the unique `DHCPv4` message type after validating the complete option stream
#[must_use]
pub fn dhcp_message_type(payload: &[u8]) -> Option<u8> {
    Some(walk_v4(payload, |_, _| {}).ok()?.0)
}

// Callers must discard partial projections if the stream later fails validation
pub fn walk_v4(payload: &[u8], mut visit: impl FnMut(u8, &[u8])) -> Result<(u8, u32), Fingerprint> {
    let (header, mut rest) = payload.split_at_checked(240).ok_or(SHORT)?;
    if !header.ends_with(&[99, 130, 83, 99]) {
        return Err(MALFORMED);
    }
    let mut kind = None;
    let mut count = 0;
    // Padding and the terminator consume the same work budget as ordinary options
    for _ in 0..MAX_DHCP_OPTIONS {
        let Some((&code, tail)) = rest.split_first() else {
            break;
        };
        rest = tail;
        match code {
            0 => continue,
            255 => {
                return match kind {
                    Some(value @ 1..=18) => Ok((value, count)),
                    Some(_) => Err(UNSUPPORTED),
                    None => Err(MALFORMED),
                };
            }
            _ => {}
        }
        if code == 53 && kind.is_some() {
            return Err(MALFORMED);
        }
        let (&length, tail) = rest.split_first().ok_or(SHORT)?;
        let (value, next) = tail.split_at_checked(usize::from(length)).ok_or(SHORT)?;
        rest = next;
        count += 1;
        if code == 53 {
            let &[message] = value else {
                return Err(MALFORMED);
            };
            kind = Some(message);
        } else {
            visit(code, value);
        }
    }
    // Preserve the distinction between a cut option stream and a missing message type
    Err(if !rest.is_empty() {
        UNSUPPORTED
    } else if kind.is_some() {
        SHORT
    } else {
        MALFORMED
    })
}

/// Nesting level within a bounded `DHCPv6` option walk
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Dhcpv6Container {
    Message,
    Addresses,
    Prefixes,
    Lease,
}

/// Walk a bounded `DHCPv6` option stream and its known identity-association containers
///
/// A single 128-option budget spans top-level and nested options. Returns `(top_count, nested_count)`
/// when the structure and caller predicate succeed.
pub fn walk_v6(
    options: &[u8],
    mut visit: impl FnMut(Dhcpv6Container, u16, &[u8]) -> Option<()>,
) -> Option<(u64, u64)> {
    fn step(
        parent: Dhcpv6Container,
        mut data: &[u8],
        top: &mut u64,
        nested: &mut u64,
        visit: &mut impl FnMut(Dhcpv6Container, u16, &[u8]) -> Option<()>,
    ) -> Option<()> {
        while !data.is_empty() {
            if *top + *nested == MAX_DHCP_OPTIONS as u64 {
                return None;
            }
            let (&[a, b, hi, lo], tail) = data.split_first_chunk::<4>()?;
            let (value, rest) = tail.split_at_checked(usize::from(u16::from_be_bytes([hi, lo])))?;
            if parent == Dhcpv6Container::Message {
                *top += 1;
            } else {
                *nested += 1;
            }
            let code = u16::from_be_bytes([a, b]);
            visit(parent, code, value)?;
            if let Some((child, fixed)) = match (parent, code) {
                (Dhcpv6Container::Message, 3) => Some((Dhcpv6Container::Addresses, 12)),
                (Dhcpv6Container::Message, 4) => Some((Dhcpv6Container::Addresses, 4)),
                (Dhcpv6Container::Message, 25) => Some((Dhcpv6Container::Prefixes, 12)),
                (Dhcpv6Container::Addresses, 5) => Some((Dhcpv6Container::Lease, 24)),
                (Dhcpv6Container::Prefixes, 26) => Some((Dhcpv6Container::Lease, 25)),
                (_, 0 | 3..=5 | 25 | 26) => return None,
                _ => None,
            } {
                step(child, value.get(fixed..)?, top, nested, visit)?;
            }
            data = rest;
        }
        Some(())
    }

    let (mut top, mut nested) = (0, 0);
    step(
        Dhcpv6Container::Message,
        options,
        &mut top,
        &mut nested,
        &mut visit,
    )?;
    Some((top, nested))
}
