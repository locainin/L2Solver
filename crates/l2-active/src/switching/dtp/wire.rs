//! Decode the version 1 DTP TLV profile with finite work

use l2_codecs::switching::{DtpError, decode_dtp};

use super::{DtpAdvertisement, DtpEvidence, DtpMalformed, DtpStatus, DtpTrunkType};
use crate::cisco_snap::{self as wire, Candidate};

pub(super) fn classify(frame: &[u8]) -> Option<DtpEvidence> {
    Some(match wire::classify(frame, 0x2004)? {
        Candidate::MalformedEnvelope => DtpEvidence::Malformed(DtpMalformed::Ethernet),
        Candidate::Payload { source, .. } if !wire::valid_source(source) => {
            DtpEvidence::Malformed(DtpMalformed::SourceMac)
        }
        Candidate::Payload { source, bytes } => decode(source, bytes),
    })
}

fn decode(source: [u8; 6], payload: &[u8]) -> DtpEvidence {
    match decode_dtp(payload) {
        Ok(frame) => DtpEvidence::Advertisement(DtpAdvertisement {
            source,
            domain: frame.domain,
            status: frame.status.map(DtpStatus),
            trunk_type: frame.trunk_type.map(DtpTrunkType),
            sender_id: frame.sender_id,
        }),
        Err(DtpError::UnsupportedVersion(version)) => DtpEvidence::UnsupportedVersion(version),
        Err(DtpError::LimitExceeded) => DtpEvidence::LimitExceeded,
        Err(DtpError::Malformed) => DtpEvidence::Malformed(DtpMalformed::Protocol),
    }
}
