//! Borrowed LLDP output types and parser budgets

/// Maximum number of bytes accepted for one LLDP data unit
pub const MAX_FRAME_LEN: usize = 0xffff;

/// Maximum number of non-End TLVs retained in one LLDP data unit
pub const MAX_TLVS: usize = 128;

/// Semantic status of a structurally decoded LLDP data unit
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Validity {
    /// The mandatory TLV sequence and mandatory field constraints are valid
    Valid,
    /// The bytes decode, but one or more mandatory semantic rules are invalid
    Invalid,
}

/// One decoded LLDP TLV borrowed from the input byte slice
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'input> {
    /// Seven-bit LLDP TLV type
    pub kind: u8,
    /// TLV information field without its two-byte header
    pub value: &'input [u8],
    /// Byte offset of the TLV header within the input slice
    pub offset: usize,
}

/// A structurally valid LLDP data unit and its semantic status
#[derive(Debug, PartialEq, Eq)]
pub struct LldpFrame<'input> {
    /// All non-End TLVs in their wire order, including unknown and duplicate types
    pub tlvs: Vec<Tlv<'input>>,
    /// Bytes after the End TLV, retained without interpreting them as TLVs
    pub padding: &'input [u8],
    /// Result of mandatory LLDP semantic validation
    pub validity: Validity,
}

use crate::semantic::validate_semantics;

impl<'input> LldpFrame<'input> {
    /// Return a TTL only when the mandatory TLV sequence is unambiguous
    #[must_use]
    pub fn ttl_seconds(&self) -> Option<u16> {
        if self.validity != Validity::Valid {
            return None;
        }
        let bytes = self.tlvs.iter().find(|tlv| tlv.kind == 3)?.value;
        Some(u16::from_be_bytes(bytes.try_into().ok()?))
    }

    /// Borrow the first TLV with the requested type, if present
    #[must_use]
    pub fn find_tlv(&self, kind: u8) -> Option<&Tlv<'input>> {
        self.tlvs.iter().find(|tlv| tlv.kind == kind)
    }

    /// Update the first TLV matching `kind`, or append a new TLV, and refresh semantic validity
    pub fn set_tlv(&mut self, kind: u8, value: &'input [u8]) {
        if let Some(existing) = self.tlvs.iter_mut().find(|tlv| tlv.kind == kind) {
            existing.value = value;
            existing.offset = 0;
        } else {
            self.tlvs.push(Tlv {
                kind,
                value,
                offset: 0,
            });
        }
        self.validity = validate_semantics(&self.tlvs);
    }

    /// Remove all TLVs matching `kind`, refresh semantic validity, and return the count removed
    pub fn remove_tlv(&mut self, kind: u8) -> usize {
        let before = self.tlvs.len();
        self.tlvs.retain(|tlv| tlv.kind != kind);
        self.validity = validate_semantics(&self.tlvs);
        before - self.tlvs.len()
    }

    /// Replace the retained bytes after the End of LLDPDU TLV
    pub const fn set_padding(&mut self, padding: &'input [u8]) {
        self.padding = padding;
    }
}
