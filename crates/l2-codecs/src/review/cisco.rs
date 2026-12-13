//! Bounded structural summaries for Cisco SNAP control bodies

use super::Fields;

pub(super) struct Tlv<'a> {
    pub(super) kind: u16,
    pub(super) value: &'a [u8],
}

// These SNAP protocols count the four header bytes in each TLV length
pub(super) fn tlv<'a>(remaining: &mut &'a [u8]) -> Option<Tlv<'a>> {
    let (&[a, b, c, d], data) = remaining.split_first_chunk::<4>()?;
    let length = u16::from_be_bytes([c, d]).checked_sub(4)?;
    let (value, rest) = data.split_at_checked(usize::from(length))?;
    *remaining = rest;
    Some(Tlv {
        kind: u16::from_be_bytes([a, b]),
        value,
    })
}

pub(super) fn dtp(data: &[u8]) -> Option<Fields> {
    let mut rest = data.strip_prefix(&[1])?;
    let mut count = 0;
    let mut result = Fields::new();
    while !rest.is_empty() {
        let item = tlv(&mut rest)?;
        match (item.kind, item.value) {
            (2, [status]) => {
                result.insert("dtp.status", u64::from(*status));
            }
            (3, [kind]) => {
                result.insert("dtp.trunk_type", u64::from(*kind));
            }
            (2 | 3, _) => return None,
            _ => (),
        }
        count += 1;
    }
    if count == 0 {
        return None;
    }
    result.insert("dtp.version", 1);
    result.insert("dtp.tlv_count", count);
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
        tlv(&mut rest)?;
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
    let (header, body) = data.split_first_chunk::<36>()?;
    // VTP v3 remains unsupported because its layout cannot be inferred from legacy records
    let [version @ (1 | 2), code, detail, 0..=32, ..] = *header else {
        return None;
    };
    let mut result = Fields::from([
        ("vtp.version", u64::from(version)),
        ("vtp.code", code.into()),
    ]);
    // Requests carry only a start value. Advertisements share a revision prefix
    if code == 3 {
        return (body.len() == 2).then_some(result);
    }
    let (revision, payload) = body.split_first_chunk::<4>()?;
    result.insert("vtp.revision", u32::from_be_bytes(*revision).into());
    match code {
        // Leave the rest of the summary opaque, including all authentication bytes
        1 if payload.len() >= 32 => {
            result.insert("vtp.followers", detail.into());
        }
        2 => {
            result.insert("vtp.record_count", records(payload)?);
        }
        _ => return None,
    }
    Some(result)
}

fn records(mut data: &[u8]) -> Option<u64> {
    let mut count = 0;
    while !data.is_empty() {
        let [length, _, _, name_len, ..] = data else {
            return None;
        };
        // The name is padded to a word boundary within the length-delimited record
        let size = usize::from(*length);
        if !size.is_multiple_of(4) || size < 12 + usize::from(*name_len).next_multiple_of(4) {
            return None;
        }
        data = data.get(size..)?;
        count += 1;
    }
    Some(count)
}
