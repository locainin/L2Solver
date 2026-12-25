//! Shared bounded validation for IGMP and MLD queries and v3/v2 membership reports

use super::{
    Fingerprint, FingerprintStatus, Protocol,
    bytes::{read_u8, read_u16},
};
use core::cmp::Ordering;

const REPORT_HEADER_LEN: usize = 8;
const MAX_REPORT_RECORDS: usize = 256;

const IGMP_HEADER_LEN: usize = 8;
const IGMP_V3_QUERY_LEN: usize = 12;
const MLD_V1_QUERY_LEN: usize = 24;
const MLD_V2_QUERY_LEN: usize = 28;

const MEMBERSHIP_QUERY: u8 = 0x11;
const IGMP_V1_MEMBERSHIP_REPORT: u8 = 0x12;
const IGMP_V2_MEMBERSHIP_REPORT: u8 = 0x16;
const IGMP_V2_LEAVE_GROUP: u8 = 0x17;
const IGMP_V3_MEMBERSHIP_REPORT: u8 = 0x22;

/// Check the bounded IGMP message shape without validating application state
pub fn fingerprint(payload: &[u8], capture_truncated: bool) -> Fingerprint {
    let Some(message_type) = read_u8(payload, 0) else {
        return Fingerprint::truncated(Protocol::Igmp);
    };

    // Only message types defined by IGMPv1 through IGMPv3 receive a positive
    // protocol fingerprint. Unknown values remain visible as unsupported.
    if !matches!(
        message_type,
        MEMBERSHIP_QUERY
            | IGMP_V1_MEMBERSHIP_REPORT
            | IGMP_V2_MEMBERSHIP_REPORT
            | IGMP_V2_LEAVE_GROUP
            | IGMP_V3_MEMBERSHIP_REPORT
    ) {
        return Fingerprint::unsupported(Protocol::Igmp);
    }

    if payload.len() < IGMP_HEADER_LEN {
        return Fingerprint::truncated(Protocol::Igmp);
    }

    let status = match message_type {
        MEMBERSHIP_QUERY => membership_query_status(
            payload,
            IGMP_HEADER_LEN,
            IGMP_V3_QUERY_LEN,
            4,
            false,
            capture_truncated,
        ),
        IGMP_V3_MEMBERSHIP_REPORT => match parse_membership_report(payload, 4) {
            Ok(_) => FingerprintStatus::Observed,
            Err(status) => status,
        },
        IGMP_V1_MEMBERSHIP_REPORT | IGMP_V2_MEMBERSHIP_REPORT | IGMP_V2_LEAVE_GROUP => {
            // Version-one and version-two messages have only the fixed eight-byte header
            if payload.len() == IGMP_HEADER_LEN {
                FingerprintStatus::Observed
            } else {
                FingerprintStatus::Malformed
            }
        }
        _ => FingerprintStatus::Unsupported,
    };

    let status = match status {
        FingerprintStatus::Observed if capture_truncated => FingerprintStatus::Truncated,
        status => status,
    };
    Fingerprint {
        protocol: Protocol::Igmp,
        status,
    }
}

/// Validate an MLD query without interpreting multicast state
pub fn mld_query_status(payload: &[u8], truncated_envelope: bool) -> FingerprintStatus {
    membership_query_status(
        payload,
        MLD_V1_QUERY_LEN,
        MLD_V2_QUERY_LEN,
        16,
        true,
        truncated_envelope,
    )
}

/// Validate an `MLDv2` membership report without interpreting multicast state
pub fn mld_report_status(payload: &[u8]) -> FingerprintStatus {
    match parse_membership_report(payload, 16) {
        Ok(_) => FingerprintStatus::Observed,
        Err(status) => status,
    }
}

fn membership_query_status(
    payload: &[u8],
    v1_len: usize,
    v2_len: usize,
    addr_width: usize,
    allow_trailing: bool,
    truncated_envelope: bool,
) -> FingerprintStatus {
    if payload.len() < v1_len {
        return FingerprintStatus::Truncated;
    }
    if payload.len() == v1_len {
        return if truncated_envelope {
            FingerprintStatus::Truncated
        } else {
            FingerprintStatus::Observed
        };
    }
    // Truncated or fragmented envelopes between v1 and v2 query sizes are incomplete v2/v3 queries
    if payload.len() < v2_len {
        return if truncated_envelope {
            FingerprintStatus::Truncated
        } else {
            FingerprintStatus::Malformed
        };
    }
    let Some(source_count) = read_u16(payload, v2_len - 2).map(usize::from) else {
        return FingerprintStatus::Truncated;
    };
    let Some(required) = source_count
        .checked_mul(addr_width)
        .and_then(|sources| v2_len.checked_add(sources))
    else {
        return FingerprintStatus::Malformed;
    };
    match payload.len().cmp(&required) {
        Ordering::Less => FingerprintStatus::Truncated,
        Ordering::Equal => {
            if truncated_envelope {
                FingerprintStatus::Truncated
            } else {
                FingerprintStatus::Observed
            }
        }
        Ordering::Greater if allow_trailing => {
            if truncated_envelope {
                FingerprintStatus::Truncated
            } else {
                FingerprintStatus::Observed
            }
        }
        Ordering::Greater => FingerprintStatus::Malformed,
    }
}

/// Validate an `IGMPv3` or `MLDv2` membership report and return `(record_count, source_count)`
pub fn parse_membership_report(
    payload: &[u8],
    addr_width: usize,
) -> Result<(u16, u64), FingerprintStatus> {
    let record_count = read_u16(payload, 6).ok_or(FingerprintStatus::Truncated)?;
    let count = usize::from(record_count);
    if count > MAX_REPORT_RECORDS {
        return Err(FingerprintStatus::Unsupported);
    }

    let record_fixed_len = 4 + addr_width;
    let mut offset = REPORT_HEADER_LEN;
    let mut total_sources = 0_u64;
    for _ in 0..count {
        let record = payload.get(offset..).ok_or(FingerprintStatus::Truncated)?;
        let record_type = read_u8(record, 0).ok_or(FingerprintStatus::Truncated)?;
        // RFC 3376 and RFC 3810 define six multicast-address record types
        if !matches!(record_type, 1..=6) {
            return Err(FingerprintStatus::Malformed);
        }
        let auxiliary_words = read_u8(record, 1)
            .map(usize::from)
            .ok_or(FingerprintStatus::Truncated)?;
        let source_count = read_u16(record, 2).ok_or(FingerprintStatus::Truncated)?;
        let record_len = usize::from(source_count)
            .checked_mul(addr_width)
            .and_then(|sources| record_fixed_len.checked_add(sources))
            .and_then(|length| length.checked_add(auxiliary_words.checked_mul(4)?))
            .ok_or(FingerprintStatus::Malformed)?;
        let next_offset = offset
            .checked_add(record_len)
            .ok_or(FingerprintStatus::Malformed)?;
        if next_offset > payload.len() {
            return Err(FingerprintStatus::Truncated);
        }
        offset = next_offset;
        total_sources += u64::from(source_count);
    }

    if offset == payload.len() {
        Ok((record_count, total_sources))
    } else {
        Err(FingerprintStatus::Malformed)
    }
}
