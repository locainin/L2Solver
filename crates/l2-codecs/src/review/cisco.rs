//! Bounded structural summaries for Cisco SNAP control bodies

use super::Fields;
use crate::passive::bytes::read_be16_tlv;

pub(super) fn dtp(data: &[u8]) -> Option<Fields> {
    let parsed = crate::switching::dtp::parse_dtp(data).ok()?;
    let mut result = Fields::from([
        ("dtp.version", u64::from(parsed.version)),
        ("dtp.tlv_count", parsed.tlv_count as u64),
    ]);
    if let Some(status) = parsed.status {
        result.insert("dtp.status", u64::from(status));
    }
    if let Some(trunk_type) = parsed.trunk_type {
        result.insert("dtp.trunk_type", u64::from(trunk_type));
    }
    Some(result)
}

pub(super) fn pagp(data: &[u8]) -> Option<Fields> {
    // Version 1 carries two fixed participant blocks before the TLV count
    let (header, mut rest) = data.split_first_chunk::<46>()?;
    let [1, flags, .., high, low] = *header else {
        return None;
    };
    let count = u16::from_be_bytes([high, low]);
    for _ in 0..count {
        let (_, _, next) = read_be16_tlv(rest)?;
        rest = next;
    }
    if !rest.is_empty() {
        return None;
    }
    Some(Fields::from([
        ("pagp.version", 1),
        ("pagp.flags", flags.into()),
        ("pagp.tlv_count", count.into()),
    ]))
}

pub(super) fn vtp(data: &[u8]) -> Option<Fields> {
    use crate::switching::vtp::{BorrowedVtpKind, parse_vtp};
    let parsed = parse_vtp(data).ok()?;
    let mut result = Fields::from([
        ("vtp.version", u64::from(parsed.version)),
        ("vtp.code", parsed.code.into()),
    ]);
    match parsed.kind {
        BorrowedVtpKind::Request {
            exact_len: true, ..
        } => {}
        BorrowedVtpKind::Request { .. } => return None,
        BorrowedVtpKind::Summary {
            revision,
            followers,
            ..
        } => {
            result.insert("vtp.revision", revision.into());
            result.insert("vtp.followers", followers.into());
        }
        BorrowedVtpKind::Subset {
            revision,
            record_count,
            ..
        } => {
            result.insert("vtp.revision", revision.into());
            result.insert("vtp.record_count", record_count);
        }
    }
    Some(result)
}
