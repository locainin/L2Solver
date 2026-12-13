//! One bounded BOOTP and option walk for classification and scalar review

use super::{Fingerprint, Protocol};

const MAX_DHCP_OPTIONS: usize = 128;
const MALFORMED: Fingerprint = Fingerprint::malformed(Protocol::Dhcp);
const SHORT: Fingerprint = Fingerprint::truncated(Protocol::Dhcp);
const UNSUPPORTED: Fingerprint = Fingerprint::unsupported(Protocol::Dhcp);

pub(super) fn fingerprint(payload: &[u8]) -> Fingerprint {
    match walk_v4(payload, |_, _| {}) {
        Ok(_) => Fingerprint::observed(Protocol::Dhcp),
        Err(reason) => reason,
    }
}

/// Read the unique `DHCPv4` message type after validating the complete option stream
#[must_use]
pub fn dhcp_message_type(payload: &[u8]) -> Option<u8> {
    Some(walk_v4(payload, |_, _| {}).ok()?.0)
}

// Callers must discard partial projections if the stream later fails validation
pub fn walk_v4(payload: &[u8], mut visit: impl FnMut(u8, &[u8])) -> Result<(u8, u32), Fingerprint> {
    let (header, mut rest) = payload.split_at_checked(240).ok_or(SHORT)?;
    if !header.ends_with(&[99, 130, 83, 99]) {
        return Err(MALFORMED);
    }
    let mut kind = None;
    let mut count = 0;
    // Padding and the terminator consume the same work budget as ordinary options
    for _ in 0..MAX_DHCP_OPTIONS {
        let Some((&code, tail)) = rest.split_first() else {
            break;
        };
        rest = tail;
        match code {
            0 => continue,
            255 => {
                return match kind {
                    Some(value @ 1..=18) => Ok((value, count)),
                    Some(_) => Err(UNSUPPORTED),
                    None => Err(MALFORMED),
                };
            }
            _ => {}
        }
        if code == 53 && kind.is_some() {
            return Err(MALFORMED);
        }
        let (&length, tail) = rest.split_first().ok_or(SHORT)?;
        let (value, next) = tail.split_at_checked(usize::from(length)).ok_or(SHORT)?;
        rest = next;
        count += 1;
        if code == 53 {
            let &[message] = value else {
                return Err(MALFORMED);
            };
            kind = Some(message);
        } else {
            visit(code, value);
        }
    }
    // Preserve the distinction between a cut option stream and a missing message type
    Err(if !rest.is_empty() {
        UNSUPPORTED
    } else if kind.is_some() {
        SHORT
    } else {
        MALFORMED
    })
}
