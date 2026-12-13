//! Byte ranges only for fields whose origin is unambiguous in this capture layout
use super::Fields;
use l2_capture::CapturedFrame;
use l2_codecs::passive::{ip_header_from_payload, link::decode_network_frame};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub(super) struct Span {
    pub offset: usize,
    pub length: usize,
}

pub(super) fn locate(frame: &CapturedFrame, fields: &Fields) -> BTreeMap<&'static str, Span> {
    let mut ranges = BTreeMap::new();
    let Some(envelope) = decode_network_frame(frame.metadata().link_type(), frame.bytes()) else {
        return ranges;
    };
    let payload = envelope.payload_offset();
    let mut insert = |name, offset: usize, length: usize| {
        if fields.contains_key(name) && offset.saturating_add(length) <= frame.captured_len() {
            ranges.insert(name, Span { offset, length });
        }
    };
    if envelope.ethernet().is_some() {
        insert("link.ethertype", payload.saturating_sub(2), 2);
        insert("link.declared_length", payload.saturating_sub(2), 2);
        insert("arp.operation", payload + 6, 2);
        insert("vlan.outer.tpid", 12, 2);
        insert("vlan.outer.pcp", 14, 1);
        insert("vlan.outer.dei", 14, 1);
        insert("vlan.inner.tpid", payload.saturating_sub(6), 2);
        insert("vlan.inner.pcp", payload.saturating_sub(4), 1);
        insert("vlan.inner.dei", payload.saturating_sub(4), 1);
    }
    if let Some(header) = ip_header_from_payload(envelope.protocol(), envelope.payload()) {
        if envelope.protocol() == 0x0800 {
            insert("ip.protocol", payload + 9, 1);
            insert("ip.declared_length", payload + 2, 2);
            insert("ipv4.checksum_valid", payload + 10, 2);
        }
        let body = payload + header.header_len;
        for key in [
            "tcp.flags",
            "tcp.fin",
            "tcp.syn",
            "tcp.rst",
            "tcp.psh",
            "tcp.ack",
            "tcp.urg",
            "tcp.ece",
            "tcp.cwr",
        ] {
            insert(key, body + 13, 1);
        }
        let checksum_offset = match header.protocol {
            6 => Some(16),
            17 | 112 => Some(6),
            58 => Some(2),
            _ => None,
        };
        if let Some(offset) = checksum_offset {
            insert("ip.payload_checksum_valid", body + offset, 2);
        }
    }
    ranges
}

// A checksum mismatch describes the saved bytes. Offload can affect a capture
pub(super) fn checksum(bytes: &[u8]) -> Option<bool> {
    let header = ip_header_from_payload(0x0800, bytes)?;
    Some(l2_codecs::checksum::verify_ipv4_header(
        bytes.get(..header.header_len)?,
    ))
}
