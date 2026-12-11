//! Bounded decoding for one kernel ARP-table binding

use std::{io, net::Ipv4Addr};

const INPUT_LIMIT: usize = 65_536;
const HEADER: [&str; 9] = [
    "IP", "address", "HW", "type", "Flags", "HW", "address", "Mask", "Device",
];

pub(super) fn parse(
    input: &[u8],
    target: Ipv4Addr,
    interface: &str,
) -> io::Result<Option<[u8; 6]>> {
    if input.is_empty() || input.len() > INPUT_LIMIT || interface.is_empty() {
        return Err(invalid());
    }
    let text = std::str::from_utf8(input).map_err(|_| invalid())?;
    let mut lines = text.lines();
    if !lines
        .next()
        .is_some_and(|line| line.split_ascii_whitespace().eq(HEADER))
    {
        return Err(invalid());
    }

    let mut selected = None;
    for line in lines {
        if line.is_empty() {
            return Err(invalid());
        }
        let mut fields = line.split_ascii_whitespace();
        let address = fields
            .next()
            .and_then(|value| value.parse::<Ipv4Addr>().ok())
            .ok_or_else(invalid)?;
        let hardware = fields.next().and_then(hex).ok_or_else(invalid)?;
        let flags = fields.next().and_then(hex).ok_or_else(invalid)?;
        let mac = fields.next().and_then(mac).ok_or_else(invalid)?;
        let mask = fields.next().ok_or_else(invalid)?;
        let device = fields.next().ok_or_else(invalid)?;
        if fields.next().is_some() {
            return Err(invalid());
        }
        if address != target {
            continue;
        }
        if selected.is_some()
            || hardware != 1
            || mask != "*"
            || device != interface
            || !matches!(flags, 0 | 2)
        {
            return Err(invalid());
        }
        if flags == 0 {
            if mac != [0; 6] {
                return Err(invalid());
            }
            selected = Some(None);
        } else {
            // The fixed lab uses only unicast endpoint identities
            if mac == [0; 6] || mac[0] & 1 != 0 {
                return Err(invalid());
            }
            selected = Some(Some(mac));
        }
    }
    Ok(selected.flatten())
}

fn hex(value: &str) -> Option<u32> {
    let digits = value.strip_prefix("0x")?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

fn mac(value: &str) -> Option<[u8; 6]> {
    let mut bytes = [0; 6];
    let mut parts = value.split(':');
    for byte in &mut bytes {
        let part = parts.next()?;
        if part.len() != 2 || !part.bytes().all(|digit| digit.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(bytes)
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid kernel ARP table")
}

#[cfg(test)]
#[path = "../../tests/arp_lab/neighbor.rs"]
mod tests;
