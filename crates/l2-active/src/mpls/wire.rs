//! Scope a unicast MPLS frame and bound its basic label-stack prefix

use l2_codecs::mpls::{MPLS_DEFAULT_MAX_DEPTH, MPLS_LABEL_LEN, MplsError, decode_mpls_stack};
use l2_core::FrameField;
use l2_onpath::MacAddress;

use super::{MplsEvidence, MplsMalformed, MplsUnsupported};

pub(super) const ETHERNET_HEADER: usize = 14;
pub(super) const LABEL_BYTES: usize = MPLS_LABEL_LEN;

pub(super) struct Parsed {
    pub evidence: MplsEvidence,
    pub label_count: usize,
}

pub(super) fn classify(bytes: &[u8], destination: MacAddress) -> Option<Parsed> {
    let frame = l2_core::decode(bytes).ok()?;
    // Only the selected unicast endpoint and ordinary MPLS EtherType are in scope
    if frame.field != FrameField::EtherType(0x8847)
        || !frame.vlan_tags.is_empty()
        || frame.destination != destination.bytes()
    {
        return None;
    }
    if MacAddress::new(frame.source).is_err() {
        return Some(parsed(MplsEvidence::Malformed(MplsMalformed::SourceMac), 0));
    }
    Some(stack(frame.payload))
}

fn stack(payload: &[u8]) -> Parsed {
    match decode_mpls_stack(payload, MPLS_DEFAULT_MAX_DEPTH) {
        Ok((labels, rest)) => {
            // No byte after BOS means that even an opaque payload was not captured
            let evidence = if rest.is_empty() {
                MplsEvidence::Malformed(MplsMalformed::MissingPayload)
            } else {
                MplsEvidence::Stack
            };
            parsed(evidence, labels.len())
        }
        Err(MplsError::InvalidSpecialPurposeLabel { decoded, .. }) => parsed(
            MplsEvidence::Malformed(MplsMalformed::SpecialPurposeLabel),
            decoded,
        ),
        Err(MplsError::UnsupportedSpecialPurposeLabel { value, decoded }) => parsed(
            MplsEvidence::Unsupported(MplsUnsupported::SpecialPurposeLabel(value)),
            decoded,
        ),
        Err(MplsError::StackDepthLimit { max_depth }) => parsed(
            MplsEvidence::Unsupported(MplsUnsupported::StackDepthLimit),
            max_depth,
        ),
        Err(MplsError::TruncatedStack { decoded }) => parsed(
            MplsEvidence::Malformed(MplsMalformed::TruncatedStack),
            decoded,
        ),
    }
}

const fn parsed(evidence: MplsEvidence, label_count: usize) -> Parsed {
    Parsed {
        evidence,
        label_count,
    }
}
