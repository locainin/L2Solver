use super::{Fingerprint, FingerprintStatus, Protocol, bytes::read_u8};

const PARAMETER_HEADER_LEN: usize = 4;
const BASIC_BODY_MIN_LEN: usize = 28;
const DEFAULT_ICV_LEN: usize = 16;
const MIN_MKPDU_LEN: usize = PARAMETER_HEADER_LEN + BASIC_BODY_MIN_LEN + DEFAULT_ICV_LEN;
const CURRENT_MKA_VERSION: u8 = 3;
const MAX_PARAMETER_SETS: usize = 64;
const ICV_INDICATOR_TYPE: u8 = 255;

/// Validated structural summary of one MKPDU
#[derive(Clone, Copy)]
pub struct MkaSummary {
    pub version: u8,
    pub parameter_count: u64,
    pub icv_indicator_present: bool,
}

/// Check the MKA Basic Parameter Set and mandatory integrity field bounds
pub fn fingerprint(payload: &[u8]) -> Fingerprint {
    match inspect(payload) {
        Ok(_) => Fingerprint::observed(Protocol::Mka),
        Err(status) => Fingerprint {
            protocol: Protocol::Mka,
            status,
        },
    }
}

/// Validate one MKPDU and return its structural counts without retaining key material
pub fn inspect(payload: &[u8]) -> Result<MkaSummary, FingerprintStatus> {
    if payload.len() < MIN_MKPDU_LEN || !payload.len().is_multiple_of(4) {
        return Err(FingerprintStatus::Malformed);
    }

    let version = read_u8(payload, 0).ok_or(FingerprintStatus::Truncated)?;
    if version == 0 {
        return Err(FingerprintStatus::Malformed);
    }
    if version > CURRENT_MKA_VERSION {
        return Err(FingerprintStatus::Unsupported);
    }

    let length_high = read_u8(payload, 2).ok_or(FingerprintStatus::Truncated)?;
    let length_low = read_u8(payload, 3).ok_or(FingerprintStatus::Truncated)?;
    let basic_body_len = usize::from(length_high & 0x0f) * 256 + usize::from(length_low);
    if basic_body_len < BASIC_BODY_MIN_LEN {
        return Err(FingerprintStatus::Malformed);
    }

    let aligned_basic_len = basic_body_len
        .checked_next_multiple_of(4)
        .ok_or(FingerprintStatus::Malformed)?;
    let basic_end = PARAMETER_HEADER_LEN
        .checked_add(aligned_basic_len)
        .ok_or(FingerprintStatus::Malformed)?;
    let parameter_end = payload
        .len()
        .checked_sub(DEFAULT_ICV_LEN)
        .ok_or(FingerprintStatus::Malformed)?;
    if basic_end > parameter_end {
        return Err(FingerprintStatus::Malformed);
    }
    let (additional, icv_indicator_present) =
        walk_parameter_sets(payload, basic_end, parameter_end)?;
    Ok(MkaSummary {
        version,
        parameter_count: 1 + additional,
        icv_indicator_present,
    })
}

fn walk_parameter_sets(
    payload: &[u8],
    mut cursor: usize,
    end: usize,
) -> Result<(u64, bool), FingerprintStatus> {
    let mut count = 0_usize;
    while cursor < end {
        count += 1;
        if count > MAX_PARAMETER_SETS {
            return Err(FingerprintStatus::Unsupported);
        }
        let header_end = cursor
            .checked_add(PARAMETER_HEADER_LEN)
            .ok_or(FingerprintStatus::Malformed)?;
        if header_end > end {
            return Err(FingerprintStatus::Malformed);
        }
        let parameter_type = read_u8(payload, cursor).ok_or(FingerprintStatus::Malformed)?;
        let length_high = read_u8(payload, cursor + 2).ok_or(FingerprintStatus::Malformed)?;
        let length_low = read_u8(payload, cursor + 3).ok_or(FingerprintStatus::Malformed)?;
        let body_len = usize::from(length_high & 0x0f) * 256 + usize::from(length_low);
        if parameter_type == ICV_INDICATOR_TYPE {
            // The ICV Indicator carries an unpadded 4-byte-aligned ICV running to the end of the MKPDU
            if body_len == 0
                || !body_len.is_multiple_of(4)
                || header_end.checked_add(body_len) != Some(payload.len())
            {
                return Err(FingerprintStatus::Malformed);
            }
            return if body_len == DEFAULT_ICV_LEN {
                Ok((count as u64, true))
            } else {
                Err(FingerprintStatus::Unsupported)
            };
        }
        let aligned_body_len = body_len
            .checked_next_multiple_of(4)
            .ok_or(FingerprintStatus::Malformed)?;
        let parameter_end = header_end
            .checked_add(aligned_body_len)
            .ok_or(FingerprintStatus::Malformed)?;
        if parameter_end > end {
            return Err(FingerprintStatus::Malformed);
        }
        cursor = parameter_end;
    }
    if cursor == end {
        Ok((count as u64, false))
    } else {
        Err(FingerprintStatus::Malformed)
    }
}
