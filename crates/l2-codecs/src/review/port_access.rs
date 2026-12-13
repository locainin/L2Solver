//! Structural metadata only. No identifiers, counters or key material

use super::Fields;

pub(super) fn macsec(data: &[u8]) -> Option<Fields> {
    let &[flags @ 0..=127, 0..=47, ..] = data else {
        return None;
    };
    let sci = flags & 0x20 != 0;
    let size = if sci { 14 } else { 6 };
    data.get(..size)?;
    Some(Fields::from([
        ("macsec.sci_present", sci.into()),
        ("macsec.encrypted", u64::from(flags & 8 != 0)),
        ("macsec.sectag_bytes", size as u64),
    ]))
}

pub(super) fn eapol(data: &[u8]) -> Option<Fields> {
    let (&[1..=3, kind, hi, lo], rest) = data.split_first_chunk::<4>()? else {
        return None;
    };
    let body = rest.get(..usize::from(u16::from_be_bytes([hi, lo])))?;
    match kind {
        0 => eap(body),
        5 => mka(body),
        _ => None,
    }
}

fn eap(body: &[u8]) -> Option<Fields> {
    let (&[code, _, hi, lo], rest) = body.split_first_chunk::<4>()?;
    if usize::from(u16::from_be_bytes([hi, lo])) != body.len() {
        return None;
    }
    let mut fields = Fields::from([("eap.code", code.into())]);
    match (code, rest) {
        // A legacy Nak is response-only and lists at least one desired type
        (2, [3, _, ..]) => {
            fields.insert("eap.method", 3);
        }
        // Other recognized method payloads stay opaque
        (1 | 2, [method, ..])
            if matches!(
                method,
                1 | 2 | 4..=6 | 13 | 18 | 21 | 23 | 25 | 26 | 43 | 50 | 52 | 55
            ) =>
        {
            fields.insert("eap.method", u64::from(*method));
        }
        (3 | 4, []) => (),
        _ => return None,
    }
    Some(fields)
}

fn mka(body: &[u8]) -> Option<Fields> {
    // Exclude the mandatory integrity value from the parameter walk
    let (sets, _) = body.split_last_chunk::<16>()?;
    let (&[version @ 1..=3, _, hi, lo], tail) = sets.split_first_chunk::<4>()? else {
        return None;
    };
    let length = parameter_len(hi, lo);
    if length < 28 {
        return None;
    }
    let mut rest = tail.get(length.next_multiple_of(4)..)?;
    let mut count = 1;
    let mut indicator = false;
    while !rest.is_empty() {
        if count == 65 {
            return None;
        }
        let (&[kind, _, hi, lo], tail) = rest.split_first_chunk::<4>()?;
        let length = parameter_len(hi, lo);
        count += 1;
        if kind == 255 {
            if length != 16 || !tail.is_empty() {
                return None;
            }
            indicator = true;
            break;
        }
        rest = tail.get(length.next_multiple_of(4)..)?;
    }
    Some(Fields::from([
        ("mka.version", version.into()),
        ("mka.parameter_count", count),
        ("mka.icv_indicator_present", indicator.into()),
    ]))
}

fn parameter_len(hi: u8, lo: u8) -> usize {
    usize::from(u16::from_be_bytes([hi & 15, lo]))
}
