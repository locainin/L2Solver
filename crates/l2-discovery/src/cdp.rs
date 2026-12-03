//! Validate CDP bodies before retaining passive observations

use std::cmp::Ordering;

use l2_codecs::{CdpError, CdpLimits, MAX_CDP_BYTES, decode_cdp};

use crate::{Fingerprint, Protocol};

const SNAP_BYTES: usize = 8;
const LIMITS: CdpLimits = CdpLimits::new(MAX_CDP_BYTES / 4, MAX_CDP_BYTES);

pub fn fingerprint(payload: &[u8], declared: u16) -> Fingerprint {
    // Decoded Ethernet frames exclude padding; check the same boundary for constructed frames
    if usize::from(declared) > MAX_CDP_BYTES + SNAP_BYTES {
        return Fingerprint::malformed(Protocol::Cdp);
    }
    match payload.len().cmp(&usize::from(declared)) {
        Ordering::Less => return Fingerprint::truncated(Protocol::Cdp),
        Ordering::Greater => return Fingerprint::malformed(Protocol::Cdp),
        Ordering::Equal => {}
    }
    let Some(body) = payload.get(SNAP_BYTES..) else {
        return Fingerprint::truncated(Protocol::Cdp);
    };
    match decode_cdp(body, LIMITS) {
        Ok(_) => Fingerprint::observed(Protocol::Cdp),
        Err(
            CdpError::TruncatedHeader { .. }
            | CdpError::TruncatedTlvHeader { .. }
            | CdpError::TruncatedTlvValue { .. },
        ) => Fingerprint::truncated(Protocol::Cdp),
        Err(CdpError::InvalidChecksum | CdpError::InvalidTlvLength { .. }) => {
            Fingerprint::malformed(Protocol::Cdp)
        }
        // Missing or ambiguous identities are outside codec selection, not proof of invalid CDP
        Err(_) => Fingerprint::unsupported(Protocol::Cdp),
    }
}
