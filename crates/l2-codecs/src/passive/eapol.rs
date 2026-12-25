use super::{Fingerprint, Protocol, mka};
use crate::dot1x::{EAPOL_PACKET_MKA, EapolError, decode_eapol};

/// Check the EAPOL header and its declared body bound
pub fn fingerprint(payload: &[u8]) -> Fingerprint {
    match decode_eapol(payload) {
        Ok(frame) if frame.header.packet_type > EAPOL_PACKET_MKA => {
            Fingerprint::unsupported(Protocol::Eapol)
        }
        Ok(frame) if frame.header.packet_type == EAPOL_PACKET_MKA => mka::fingerprint(frame.body),
        // Bytes beyond the EAPOL length can be Ethernet minimum-frame padding
        Ok(_) => Fingerprint::observed(Protocol::Eapol),
        Err(EapolError::TruncatedHeader { .. } | EapolError::TruncatedBody { .. }) => {
            Fingerprint::truncated(Protocol::Eapol)
        }
        Err(EapolError::InvalidVersion | EapolError::NonEmptyControlPacket { .. }) => {
            Fingerprint::malformed(Protocol::Eapol)
        }
        Err(EapolError::UnsupportedVersion(_)) => Fingerprint::unsupported(Protocol::Eapol),
    }
}
