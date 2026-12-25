use super::model::FtpEndpoint;
use crate::application::{ByteRange, ParseStatus};
use l2_discovery::NetworkAddress;
use std::net::{Ipv4Addr, Ipv6Addr};

pub(super) fn parse_port(argument: &[u8]) -> Option<FtpEndpoint> {
    parse_ipv4_endpoint_tuple(argument)
}

fn parse_ipv4_endpoint_tuple(bytes: &[u8]) -> Option<FtpEndpoint> {
    let fields = decimal_fields(bytes, 6)?;
    let mut address = [0_u8; 4];
    for (slot, field) in address.iter_mut().zip(fields.iter().take(4)) {
        *slot = u8::try_from(*field).ok()?;
    }
    let high = u8::try_from(*fields.get(4)?).ok()?;
    let low = u8::try_from(*fields.get(5)?).ok()?;
    let port = u16::from(high) * 256 + u16::from(low);
    (port != 0).then_some(FtpEndpoint {
        address: Some(NetworkAddress::Ipv4(address)),
        port,
    })
}

pub(super) fn parse_eprt(argument: &[u8]) -> Option<FtpEndpoint> {
    let delimiter = *argument.first()?;
    if !(33..=126).contains(&delimiter) {
        return None;
    }
    let fields = argument
        .split(|byte| *byte == delimiter)
        .collect::<Vec<_>>();
    if fields.len() != 5 || *fields.first()? != b"" || *fields.get(4)? != b"" {
        return None;
    }
    let family = *fields.get(1)?;
    let address = *fields.get(2)?;
    let port = parse_port_number(fields.get(3)?)?;
    let address_text = std::str::from_utf8(address).ok()?;
    let address = match family {
        b"1" => NetworkAddress::Ipv4(address_text.parse::<Ipv4Addr>().ok()?.octets()),
        b"2" => NetworkAddress::Ipv6(address_text.parse::<Ipv6Addr>().ok()?.octets()),
        _ => return None,
    };
    Some(FtpEndpoint {
        address: Some(address),
        port,
    })
}

pub(super) fn parse_passive_endpoint(
    bytes: &[u8],
    range: ByteRange,
    code: u16,
) -> Result<Option<FtpEndpoint>, ParseStatus> {
    let Some(reply) = range.slice(bytes) else {
        return Err(ParseStatus::Unsupported);
    };
    let mut endpoint = None;
    let mut search_start = 0;
    while let Some(relative_open) = reply
        .get(search_start..)
        .and_then(|tail| tail.iter().position(|byte| *byte == b'('))
    {
        let open = search_start + relative_open;
        let after_open = open + 1;
        let Some(relative_close) = reply
            .get(after_open..)
            .and_then(|tail| tail.iter().position(|byte| *byte == b')'))
        else {
            return Err(ParseStatus::Unsupported);
        };
        let close = after_open + relative_close;
        let content = reply
            .get(after_open..close)
            .ok_or(ParseStatus::Unsupported)?;
        let candidate = match code {
            227 => parse_pasv_tuple(content),
            229 => parse_epsv_tuple(content),
            _ => None,
        };
        if let Some(candidate) = candidate {
            if endpoint.is_some() {
                return Err(ParseStatus::Ambiguous);
            }
            endpoint = Some(candidate);
        }
        search_start = close + 1;
    }
    endpoint.map(Some).ok_or(ParseStatus::Unsupported)
}

fn parse_pasv_tuple(content: &[u8]) -> Option<FtpEndpoint> {
    parse_ipv4_endpoint_tuple(content)
}

fn parse_epsv_tuple(content: &[u8]) -> Option<FtpEndpoint> {
    let delimiter = *content.first()?;
    if !(33..=126).contains(&delimiter) || matches!(delimiter, b'(' | b')') {
        return None;
    }
    if content.get(1) != Some(&delimiter) || content.get(2) != Some(&delimiter) {
        return None;
    }
    let last = content.len().checked_sub(1)?;
    if content.get(last) != Some(&delimiter) || last < 4 {
        return None;
    }
    let port = parse_port_number(content.get(3..last)?)?;
    Some(FtpEndpoint {
        address: None,
        port,
    })
}

fn decimal_fields(bytes: &[u8], expected: usize) -> Option<Vec<u16>> {
    let mut fields = Vec::with_capacity(expected);
    for value in bytes.split(|byte| *byte == b',') {
        if fields.len() == expected {
            return None;
        }
        let number = parse_decimal(value)?;
        fields.push(number);
    }
    (fields.len() == expected).then_some(fields)
}

fn parse_port_number(bytes: &[u8]) -> Option<u16> {
    let port = parse_decimal(bytes)?;
    if port == 0 {
        return None;
    }
    Some(port)
}

pub(super) fn parse_decimal(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0_u16, |value, digit| {
        if !digit.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u16::from(digit - b'0'))
    })
}
