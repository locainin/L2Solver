//! Check ISL framing without exposing or interpreting encapsulated user traffic

use l2_codecs::isl::{
    ISL_HEADER_LEN, ISL_OUTER_HEADER_LEN, ISL_SUFFIX_LEN, IslError, decode_isl_header,
    has_isl_prefix,
};

use super::{IslEvidence, IslHeader, IslMalformed};

const INNER_FCS_BYTES: usize = 4;
// Cisco specifies a 64-byte minimum encapsulated Ethernet frame including FCS
const MIN_INNER_BYTES: usize = 64;
// Cisco documents a maximum of 24,575 bytes for the encapsulated frame
const MAX_INNER_BYTES: usize = 24_575;

pub(super) fn classify(frame: &[u8]) -> Option<IslEvidence> {
    // Recognize either 40-bit prefix before interpreting any other field
    if !has_isl_prefix(frame) {
        return None;
    }
    Some(decode(frame))
}

fn decode(frame: &[u8]) -> IslEvidence {
    let Some(raw_header) = frame.get(..ISL_HEADER_LEN) else {
        return IslEvidence::Malformed(IslMalformed::Header);
    };
    // Preserve source-MAC rejection before checking LLC, HSA, or media bytes
    let Some(source) = raw_header
        .get(6..12)
        .and_then(|bytes| <[u8; 6]>::try_from(bytes).ok())
    else {
        return IslEvidence::Malformed(IslMalformed::Header);
    };
    let [first, ..] = source;
    if source == [0; 6] || first & 1 != 0 {
        return IslEvidence::Malformed(IslMalformed::SourceMac);
    }
    let header = match decode_isl_header(raw_header) {
        Ok(header) => header,
        Err(IslError::UnsupportedMedia(media)) => return IslEvidence::UnsupportedMedia(media),
        Err(_) => return IslEvidence::Malformed(IslMalformed::Header),
    };
    if header.length == 0 {
        // Some dissectors accept zero, but it does not establish the inner boundary
        return IslEvidence::UnsupportedLength;
    }
    let length_usize = usize::from(header.length);
    let Some(inner_len) = header.length.checked_sub(ISL_SUFFIX_LEN).map(usize::from) else {
        return IslEvidence::Malformed(IslMalformed::Length);
    };
    if inner_len > MAX_INNER_BYTES {
        return IslEvidence::LimitExceeded;
    }
    if inner_len < MIN_INNER_BYTES {
        return IslEvidence::Malformed(IslMalformed::Length);
    }
    // The declared boundary excludes any possible outer FCS or padding
    let Some(payload) = frame.get(ISL_HEADER_LEN..ISL_OUTER_HEADER_LEN + length_usize) else {
        return IslEvidence::Malformed(IslMalformed::Length);
    };
    // Remove the protocol-designated inner FCS before validating Ethernet lengths
    let Some(inner) = payload.get(..inner_len - INNER_FCS_BYTES) else {
        return IslEvidence::Malformed(IslMalformed::Length);
    };
    // Validate the inner Ethernet envelope without interpreting user payload
    if l2_core::decode(inner).is_err() {
        return IslEvidence::Malformed(IslMalformed::InnerEthernet);
    }
    IslEvidence::Frame(IslHeader {
        destination: header.destination,
        source: header.source,
        length: header.length,
        vlan_bpdu: header.vlan_bpdu,
        port_index: header.port_index,
        reserved: header.reserved,
    })
}
