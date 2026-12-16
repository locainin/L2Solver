//! Decode supported VTP fields without treating them as authenticated state

use l2_codecs::switching::{VtpError, VtpKind, decode_vtp};

use super::{VtpEvidence, VtpMalformed, VtpMessage, VtpMessageKind, VtpVlan};
use crate::cisco_snap::{self as wire, Candidate};

pub(super) fn classify(frame: &[u8]) -> Option<VtpEvidence> {
    Some(match wire::classify(frame, 0x2003)? {
        Candidate::MalformedEnvelope => VtpEvidence::Malformed(VtpMalformed::Ethernet),
        Candidate::Payload { source, .. } if !wire::valid_source(source) => {
            VtpEvidence::Malformed(VtpMalformed::SourceMac)
        }
        Candidate::Payload { source, bytes } => decode(source, bytes),
    })
}

fn decode(source: [u8; 6], payload: &[u8]) -> VtpEvidence {
    match decode_vtp(payload) {
        Ok(frame) => {
            let kind = match frame.kind {
                // Fixed digest and timestamp are intentionally omitted from active evidence
                VtpKind::Summary {
                    revision,
                    followers,
                    updater,
                    ..
                } => VtpMessageKind::Summary {
                    revision,
                    followers,
                    updater,
                },
                VtpKind::Subset {
                    revision,
                    sequence,
                    vlans,
                } => VtpMessageKind::Subset {
                    revision,
                    sequence,
                    vlans: vlans
                        .into_iter()
                        .map(|vlan| VtpVlan {
                            id: vlan.id,
                            status: vlan.status,
                            vlan_type: vlan.vlan_type,
                            mtu: vlan.mtu,
                            said: vlan.said,
                            name: vlan.name,
                            tlvs: vlan.tlvs,
                        })
                        .collect(),
                },
                VtpKind::Request { start_value } => VtpMessageKind::Request { start_value },
            };
            VtpEvidence::Message(VtpMessage {
                source,
                version: frame.version,
                domain: frame.domain,
                kind,
            })
        }
        Err(VtpError::UnsupportedVersion(version)) => VtpEvidence::UnsupportedVersion(version),
        Err(VtpError::UnsupportedMessage(code)) => VtpEvidence::UnsupportedMessage(code),
        Err(VtpError::LimitExceeded) => VtpEvidence::LimitExceeded,
        Err(VtpError::Malformed) => VtpEvidence::Malformed(VtpMalformed::Protocol),
    }
}
