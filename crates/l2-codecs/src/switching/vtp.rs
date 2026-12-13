//! Canonical Cisco VTP v1/v2 decoding, mutation, and encoding

use core::fmt;
use std::net::Ipv4Addr;

/// Maximum byte length of a VTP management domain name
pub const VTP_MAX_DOMAIN_BYTES: usize = 32;
/// Maximum VLAN records decoded in one VTP subset advertisement
pub const VTP_MAX_VLANS: usize = 64;
/// Maximum nested VLAN TLVs decoded across one VTP subset advertisement
pub const VTP_MAX_TLVS: usize = 128;

const COMMON_BYTES: usize = 36;
const SUMMARY_BYTES: usize = 72;
const SUBSET_HEADER_BYTES: usize = 40;
const REQUEST_BYTES: usize = 38;
const VLAN_HEADER_BYTES: usize = 12;
const MAX_VLAN_NAME_BYTES: usize = 240;
const CODE_SUMMARY: u8 = 1;
const CODE_SUBSET: u8 = 2;
const CODE_REQUEST: u8 = 3;

/// Errors returned while decoding a VTP payload
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VtpError {
    /// The VTP version is outside the supported v1/v2 profile
    UnsupportedVersion(u8),
    /// The VTP message code is outside Summary (1), Subset (2), and Request (3)
    UnsupportedMessage(u8),
    /// The VLAN record or nested TLV count exceeded the local budget
    LimitExceeded,
    /// The header, domain length, VLAN record, or nested TLV failed structural checks
    Malformed,
}

impl fmt::Display for VtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => write!(f, "unsupported VTP version {version}"),
            Self::UnsupportedMessage(code) => write!(f, "unsupported VTP message code {code}"),
            Self::LimitExceeded => f.write_str("VTP record or TLV count exceeded limit"),
            Self::Malformed => f.write_str("malformed VTP payload"),
        }
    }
}

impl std::error::Error for VtpError {}

/// Errors returned while encoding a VTP payload
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VtpEncodeError {
    /// Only VTP versions 1 and 2 can be encoded
    UnsupportedVersion(u8),
    /// The management domain exceeds [`VTP_MAX_DOMAIN_BYTES`]
    DomainTooLong { length: usize, max: usize },
    /// A subset message has an invalid zero sequence number
    InvalidSequence,
    /// A subset message contains more than [`VTP_MAX_VLANS`] records
    TooManyVlans { count: usize, max: usize },
    /// A VLAN record name is too long for the 8-bit aligned record length
    VlanNameTooLong { length: usize, max: usize },
    /// The caller output slice is smaller than the encoded VTP payload
    BufferTooShort { needed: usize, available: usize },
}

impl fmt::Display for VtpEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => write!(f, "unsupported VTP version {version}"),
            Self::DomainTooLong { length, max } => {
                write!(f, "VTP domain length {length} exceeds maximum {max}")
            }
            Self::InvalidSequence => f.write_str("VTP subset sequence number cannot be zero"),
            Self::TooManyVlans { count, max } => {
                write!(f, "VTP subset VLAN count {count} exceeds maximum {max}")
            }
            Self::VlanNameTooLong { length, max } => {
                write!(f, "VTP VLAN name length {length} exceeds maximum {max}")
            }
            Self::BufferTooShort { needed, available } => {
                write!(
                    f,
                    "VTP output buffer is too short: need {needed} bytes, have {available}"
                )
            }
        }
    }
}

impl std::error::Error for VtpEncodeError {}

/// One VLAN record carried in a VTP subset advertisement
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VtpVlanRecord {
    pub id: u16,
    pub status: u8,
    pub vlan_type: u8,
    pub mtu: u16,
    pub said: u32,
    pub name: Vec<u8>,
}

impl VtpVlanRecord {
    /// Update the VLAN name bytes
    pub fn set_name(&mut self, name: Vec<u8>) {
        self.name = name;
    }

    /// Update the advertised MTU
    pub const fn set_mtu(&mut self, mtu: u16) {
        self.mtu = mtu;
    }

    /// Update the VLAN status byte
    pub const fn set_status(&mut self, status: u8) {
        self.status = status;
    }
}

/// Supported VTP v1/v2 message variants
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VtpKind {
    /// Summary advertisement
    Summary {
        revision: u32,
        followers: u8,
        updater: Ipv4Addr,
        timestamp: [u8; 12],
        md5_digest: [u8; 16],
    },
    /// Subset advertisement carrying zero or more VLAN records
    Subset {
        revision: u32,
        sequence: u8,
        vlans: Vec<VtpVlanRecord>,
    },
    /// Advertisement request
    Request { start_value: u16 },
}

/// Decoded or constructible VTP v1/v2 message
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VtpFrame {
    pub version: u8,
    pub domain: Vec<u8>,
    pub kind: VtpKind,
}

impl VtpFrame {
    /// Update the VTP version (`1` or `2`)
    pub const fn set_version(&mut self, version: u8) {
        self.version = version;
    }

    /// Replace the management domain name bytes
    pub fn set_domain(&mut self, domain: Vec<u8>) {
        self.domain = domain;
    }

    /// Update the configuration revision on Summary or Subset frames
    pub const fn set_revision(&mut self, new_revision: u32) -> bool {
        match &mut self.kind {
            VtpKind::Summary { revision, .. } | VtpKind::Subset { revision, .. } => {
                *revision = new_revision;
                true
            }
            VtpKind::Request { .. } => false,
        }
    }

    /// Append a VLAN record to a Subset frame
    pub fn add_vlan(&mut self, vlan: VtpVlanRecord) -> bool {
        if let VtpKind::Subset { vlans, .. } = &mut self.kind {
            vlans.push(vlan);
            true
        } else {
            false
        }
    }

    /// Remove all VLAN records matching `id` from a Subset frame
    pub fn remove_vlan(&mut self, id: u16) -> bool {
        if let VtpKind::Subset { vlans, .. } = &mut self.kind {
            let before = vlans.len();
            vlans.retain(|vlan| vlan.id != id);
            vlans.len() != before
        } else {
            false
        }
    }
}

/// Decode one VTP v1 or v2 payload beginning at its version byte
///
/// # Errors
/// Returns [`VtpError`] when the version or code is unsupported, limits are exceeded,
/// or any header, VLAN record, or nested TLV is malformed
pub fn decode_vtp(payload: &[u8]) -> Result<VtpFrame, VtpError> {
    let version = *payload.first().ok_or(VtpError::Malformed)?;
    if !matches!(version, 1 | 2) {
        return Err(VtpError::UnsupportedVersion(version));
    }
    let code = *payload.get(1).ok_or(VtpError::Malformed)?;
    if !matches!(code, CODE_SUMMARY..=CODE_REQUEST) {
        return Err(VtpError::UnsupportedMessage(code));
    }
    let domain_len = usize::from(*payload.get(3).ok_or(VtpError::Malformed)?);
    if domain_len > VTP_MAX_DOMAIN_BYTES || payload.len() < COMMON_BYTES {
        return Err(VtpError::Malformed);
    }
    let domain = payload
        .get(4..4 + domain_len)
        .ok_or(VtpError::Malformed)?
        .to_vec();
    let field = *payload.get(2).ok_or(VtpError::Malformed)?;
    let kind = decode_kind(code, field, payload)?;
    Ok(VtpFrame {
        version,
        domain,
        kind,
    })
}

/// Return the canonical encoded byte length of a VTP v1/v2 payload
///
/// # Errors
/// Returns [`VtpEncodeError`] when any header or VLAN record field is invalid
pub fn vtp_encoded_len(frame: &VtpFrame) -> Result<usize, VtpEncodeError> {
    if !matches!(frame.version, 1 | 2) {
        return Err(VtpEncodeError::UnsupportedVersion(frame.version));
    }
    if frame.domain.len() > VTP_MAX_DOMAIN_BYTES {
        return Err(VtpEncodeError::DomainTooLong {
            length: frame.domain.len(),
            max: VTP_MAX_DOMAIN_BYTES,
        });
    }
    match &frame.kind {
        VtpKind::Summary { .. } => Ok(SUMMARY_BYTES),
        VtpKind::Request { .. } => Ok(REQUEST_BYTES),
        VtpKind::Subset {
            sequence, vlans, ..
        } => {
            if *sequence == 0 {
                return Err(VtpEncodeError::InvalidSequence);
            }
            if vlans.len() > VTP_MAX_VLANS {
                return Err(VtpEncodeError::TooManyVlans {
                    count: vlans.len(),
                    max: VTP_MAX_VLANS,
                });
            }
            let mut total = SUBSET_HEADER_BYTES;
            for vlan in vlans {
                if vlan.name.len() > MAX_VLAN_NAME_BYTES {
                    return Err(VtpEncodeError::VlanNameTooLong {
                        length: vlan.name.len(),
                        max: MAX_VLAN_NAME_BYTES,
                    });
                }
                total += VLAN_HEADER_BYTES + align4(vlan.name.len());
            }
            Ok(total)
        }
    }
}

/// Encode a canonical VTP v1/v2 payload into `destination`
///
/// # Errors
/// Returns [`VtpEncodeError`] when the frame is invalid or `destination` is too short
pub fn encode_vtp(frame: &VtpFrame, destination: &mut [u8]) -> Result<usize, VtpEncodeError> {
    let length = vtp_encoded_len(frame)?;
    let Some(output) = destination.get_mut(..length) else {
        return Err(VtpEncodeError::BufferTooShort {
            needed: length,
            available: destination.len(),
        });
    };
    let (code, field) = match &frame.kind {
        VtpKind::Summary { followers, .. } => (CODE_SUMMARY, *followers),
        VtpKind::Subset { sequence, .. } => (CODE_SUBSET, *sequence),
        VtpKind::Request { .. } => (CODE_REQUEST, 0),
    };
    let [.., domain_len] = frame.domain.len().to_be_bytes();
    let mut domain_slot = [0_u8; VTP_MAX_DOMAIN_BYTES];
    if let Some(prefix) = domain_slot.get_mut(..frame.domain.len()) {
        prefix.copy_from_slice(&frame.domain);
    }
    let mut cursor = write_bytes(output, &[frame.version, code, field, domain_len]);
    cursor = write_bytes(cursor, &domain_slot);

    match &frame.kind {
        VtpKind::Summary {
            revision,
            updater,
            timestamp,
            md5_digest,
            ..
        } => {
            cursor = write_bytes(cursor, &revision.to_be_bytes());
            cursor = write_bytes(cursor, &updater.octets());
            cursor = write_bytes(cursor, timestamp);
            cursor.copy_from_slice(md5_digest);
        }
        VtpKind::Subset {
            revision, vlans, ..
        } => {
            cursor = write_bytes(cursor, &revision.to_be_bytes());
            for vlan in vlans {
                cursor = write_vlan_record(cursor, vlan);
            }
        }
        VtpKind::Request { start_value } => {
            cursor.copy_from_slice(&start_value.to_be_bytes());
        }
    }
    Ok(length)
}

fn decode_kind(code: u8, field: u8, payload: &[u8]) -> Result<VtpKind, VtpError> {
    match code {
        CODE_SUMMARY => {
            if payload.len() < SUMMARY_BYTES {
                return Err(VtpError::Malformed);
            }
            let revision = be32(payload, 36)?;
            let updater = Ipv4Addr::from(read_array::<4>(payload, 40)?);
            let timestamp = read_array::<12>(payload, 44)?;
            let md5_digest = read_array::<16>(payload, 56)?;
            Ok(VtpKind::Summary {
                revision,
                followers: field,
                updater,
                timestamp,
                md5_digest,
            })
        }
        CODE_SUBSET => {
            if payload.len() < SUBSET_HEADER_BYTES || field == 0 {
                return Err(VtpError::Malformed);
            }
            let revision = be32(payload, 36)?;
            let records = payload
                .get(SUBSET_HEADER_BYTES..)
                .ok_or(VtpError::Malformed)?;
            Ok(VtpKind::Subset {
                revision,
                sequence: field,
                vlans: decode_vlan_records(records)?,
            })
        }
        CODE_REQUEST => {
            if payload.len() < REQUEST_BYTES {
                return Err(VtpError::Malformed);
            }
            Ok(VtpKind::Request {
                start_value: be16(payload, 36)?,
            })
        }
        _ => Err(VtpError::UnsupportedMessage(code)),
    }
}

fn decode_vlan_records(mut remaining: &[u8]) -> Result<Vec<VtpVlanRecord>, VtpError> {
    let mut result = Vec::new();
    let mut tlv_count = 0_usize;
    while !remaining.is_empty() {
        if result.len() == VTP_MAX_VLANS {
            return Err(VtpError::LimitExceeded);
        }
        let length = usize::from(*remaining.first().ok_or(VtpError::Malformed)?);
        if length < VLAN_HEADER_BYTES {
            return Err(VtpError::Malformed);
        }
        let (record, next) = remaining
            .split_at_checked(length)
            .ok_or(VtpError::Malformed)?;
        result.push(decode_vlan_record(record, &mut tlv_count)?);
        remaining = next;
    }
    Ok(result)
}

fn decode_vlan_record(record: &[u8], tlv_count: &mut usize) -> Result<VtpVlanRecord, VtpError> {
    let status = *record.get(1).ok_or(VtpError::Malformed)?;
    let vlan_type = *record.get(2).ok_or(VtpError::Malformed)?;
    let name_len = usize::from(*record.get(3).ok_or(VtpError::Malformed)?);
    let name_padded = align4(name_len);
    let name = record
        .get(VLAN_HEADER_BYTES..VLAN_HEADER_BYTES + name_len)
        .ok_or(VtpError::Malformed)?
        .to_vec();
    let mut extensions = record
        .get(VLAN_HEADER_BYTES + name_padded..)
        .ok_or(VtpError::Malformed)?;
    // Nested VLAN TLV length counts 16-bit values rather than bytes
    while !extensions.is_empty() {
        if *tlv_count == VTP_MAX_TLVS {
            return Err(VtpError::LimitExceeded);
        }
        let ([_, words], body) = extensions
            .split_first_chunk::<2>()
            .ok_or(VtpError::Malformed)?;
        let (_, next) = body
            .split_at_checked(usize::from(*words) * 2)
            .ok_or(VtpError::Malformed)?;
        *tlv_count += 1;
        extensions = next;
    }
    Ok(VtpVlanRecord {
        id: be16(record, 4)?,
        status,
        vlan_type,
        mtu: be16(record, 6)?,
        said: be32(record, 8)?,
        name,
    })
}

fn write_vlan_record<'output>(
    output: &'output mut [u8],
    vlan: &VtpVlanRecord,
) -> &'output mut [u8] {
    let name_padded = align4(vlan.name.len());
    let record_len = VLAN_HEADER_BYTES + name_padded;
    let [.., len_byte] = record_len.to_be_bytes();
    let [.., name_len_byte] = vlan.name.len().to_be_bytes();
    let [id_hi, id_lo] = vlan.id.to_be_bytes();
    let [mtu_hi, mtu_lo] = vlan.mtu.to_be_bytes();
    let [s0, s1, s2, s3] = vlan.said.to_be_bytes();
    let header = [
        len_byte,
        vlan.status,
        vlan.vlan_type,
        name_len_byte,
        id_hi,
        id_lo,
        mtu_hi,
        mtu_lo,
        s0,
        s1,
        s2,
        s3,
    ];
    let mut cursor = write_bytes(output, &header);
    cursor = write_bytes(cursor, &vlan.name);
    let pad = name_padded - vlan.name.len();
    let (zeros, rest) = cursor.split_at_mut(pad);
    zeros.fill(0);
    rest
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn read_array<const N: usize>(input: &[u8], offset: usize) -> Result<[u8; N], VtpError> {
    input
        .get(offset..offset + N)
        .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
        .ok_or(VtpError::Malformed)
}

fn be16(input: &[u8], offset: usize) -> Result<u16, VtpError> {
    Ok(u16::from_be_bytes(read_array::<2>(input, offset)?))
}

fn be32(input: &[u8], offset: usize) -> Result<u32, VtpError> {
    Ok(u32::from_be_bytes(read_array::<4>(input, offset)?))
}

const fn write_bytes<'output>(output: &'output mut [u8], bytes: &[u8]) -> &'output mut [u8] {
    let (field, rest) = output.split_at_mut(bytes.len());
    field.copy_from_slice(bytes);
    rest
}
