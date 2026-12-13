//! Canonical MPLS label-stack decoding, mutation, and encoding

use core::fmt;

/// Byte length of one MPLS label-stack entry
pub const MPLS_LABEL_LEN: usize = 4;
/// Maximum value of a 20-bit MPLS label
pub const MPLS_MAX_LABEL: u32 = 0x000f_ffff;
/// Maximum value of a 3-bit MPLS traffic class field
pub const MPLS_MAX_TC: u8 = 7;
/// Default bounded inspection depth for MPLS label stacks
pub const MPLS_DEFAULT_MAX_DEPTH: usize = 16;

/// Errors returned while decoding an MPLS label stack
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MplsError {
    /// Input ended before reaching a bottom-of-stack label
    TruncatedStack { decoded: usize },
    /// No bottom-of-stack bit appeared within `max_depth` and additional words remain
    StackDepthLimit { max_depth: usize },
    /// A basic special-purpose label (`0`, `1`, `2`, or `3`) appeared in an invalid position
    InvalidSpecialPurposeLabel { value: u32, decoded: usize },
    /// A reserved special-purpose label (`4..=15`) requires deeper parser semantics
    UnsupportedSpecialPurposeLabel { value: u32, decoded: usize },
}

impl fmt::Display for MplsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedStack { decoded } => {
                write!(f, "truncated MPLS label stack after {decoded} label(s)")
            }
            Self::StackDepthLimit { max_depth } => {
                write!(f, "MPLS label stack exceeded maximum depth {max_depth}")
            }
            Self::InvalidSpecialPurposeLabel { value, decoded } => {
                write!(
                    f,
                    "invalid special-purpose MPLS label {value} at depth {decoded}"
                )
            }
            Self::UnsupportedSpecialPurposeLabel { value, decoded } => {
                write!(
                    f,
                    "unsupported special-purpose MPLS label {value} at depth {decoded}"
                )
            }
        }
    }
}

impl std::error::Error for MplsError {}

/// Errors returned while constructing or encoding an MPLS label stack
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MplsEncodeError {
    /// The label stack slice is empty
    EmptyStack,
    /// A label value exceeds 20 bits
    LabelOutOfRange { value: u32 },
    /// A traffic-class value exceeds 3 bits
    TrafficClassOutOfRange { value: u8 },
    /// Only the final entry in an encoded stack may carry the bottom-of-stack bit
    InvalidBottomOfStack,
    /// A basic special-purpose label (`0`, `1`, `2`, or `3`) is invalid in its stack position
    InvalidSpecialPurposeLabel { value: u32 },
    /// The caller output slice is smaller than the encoded stack
    BufferTooShort { needed: usize, available: usize },
}

impl fmt::Display for MplsEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyStack => f.write_str("MPLS label stack cannot be empty"),
            Self::LabelOutOfRange { value } => {
                write!(f, "MPLS label value {value} exceeds 20-bit maximum")
            }
            Self::TrafficClassOutOfRange { value } => {
                write!(f, "MPLS traffic class {value} exceeds 3-bit maximum")
            }
            Self::InvalidBottomOfStack => {
                f.write_str("only the final MPLS label may set bottom-of-stack")
            }
            Self::InvalidSpecialPurposeLabel { value } => {
                write!(
                    f,
                    "invalid special-purpose MPLS label {value} for its stack position"
                )
            }
            Self::BufferTooShort { needed, available } => {
                write!(
                    f,
                    "MPLS output buffer is too short: need {needed} bytes, have {available}"
                )
            }
        }
    }
}

impl std::error::Error for MplsEncodeError {}

/// One 32-bit MPLS label-stack entry
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MplsLabel {
    value: u32,
    traffic_class: u8,
    bottom_of_stack: bool,
    ttl: u8,
}

impl MplsLabel {
    /// Construct a validated MPLS label-stack entry
    ///
    /// # Errors
    /// Returns [`MplsEncodeError`] when `value > 0x000f_ffff` or `traffic_class > 7`
    pub const fn new(
        value: u32,
        traffic_class: u8,
        bottom_of_stack: bool,
        ttl: u8,
    ) -> Result<Self, MplsEncodeError> {
        if value > MPLS_MAX_LABEL {
            return Err(MplsEncodeError::LabelOutOfRange { value });
        }
        if traffic_class > MPLS_MAX_TC {
            return Err(MplsEncodeError::TrafficClassOutOfRange {
                value: traffic_class,
            });
        }
        Ok(Self {
            value,
            traffic_class,
            bottom_of_stack,
            ttl,
        })
    }

    /// Decode one four-byte MPLS label-stack entry
    #[must_use]
    pub const fn from_bytes([first, second, third, ttl]: [u8; 4]) -> Self {
        Self {
            value: ((first as u32) << 12) | ((second as u32) << 4) | ((third as u32) >> 4),
            traffic_class: (third >> 1) & 7,
            bottom_of_stack: third & 1 != 0,
            ttl,
        }
    }

    /// Encode this label-stack entry into four big-endian wire bytes
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 4] {
        let word = ((self.value & MPLS_MAX_LABEL) << 12)
            | (((self.traffic_class & MPLS_MAX_TC) as u32) << 9)
            | if self.bottom_of_stack { 1 << 8 } else { 0 }
            | (self.ttl as u32);
        word.to_be_bytes()
    }

    /// Return the 20-bit label value
    #[must_use]
    pub const fn value(self) -> u32 {
        self.value
    }

    /// Return the 3-bit traffic-class field
    #[must_use]
    pub const fn traffic_class(self) -> u8 {
        self.traffic_class
    }

    /// Return whether this entry carries the bottom-of-stack bit
    #[must_use]
    pub const fn bottom_of_stack(self) -> bool {
        self.bottom_of_stack
    }

    /// Return the 8-bit time-to-live field
    #[must_use]
    pub const fn ttl(self) -> u8 {
        self.ttl
    }

    /// Update the 20-bit label value
    ///
    /// # Errors
    /// Returns [`MplsEncodeError::LabelOutOfRange`] when `value > 0x000f_ffff`
    pub const fn set_value(&mut self, value: u32) -> Result<(), MplsEncodeError> {
        if value > MPLS_MAX_LABEL {
            return Err(MplsEncodeError::LabelOutOfRange { value });
        }
        self.value = value;
        Ok(())
    }

    /// Update the 3-bit traffic-class field
    ///
    /// # Errors
    /// Returns [`MplsEncodeError::TrafficClassOutOfRange`] when `traffic_class > 7`
    pub const fn set_traffic_class(&mut self, traffic_class: u8) -> Result<(), MplsEncodeError> {
        if traffic_class > MPLS_MAX_TC {
            return Err(MplsEncodeError::TrafficClassOutOfRange {
                value: traffic_class,
            });
        }
        self.traffic_class = traffic_class;
        Ok(())
    }

    /// Set or clear the bottom-of-stack bit
    pub const fn set_bottom_of_stack(&mut self, bottom_of_stack: bool) {
        self.bottom_of_stack = bottom_of_stack;
    }

    /// Update the 8-bit time-to-live field
    pub const fn set_ttl(&mut self, ttl: u8) {
        self.ttl = ttl;
    }
}

/// Decode a bounded MPLS label stack and return the labels and trailing payload slice
///
/// # Errors
/// Returns [`MplsError`] on truncation, depth limits, or invalid/unsupported special-purpose labels
pub fn decode_mpls_stack(
    payload: &[u8],
    max_depth: usize,
) -> Result<(Vec<MplsLabel>, &[u8]), MplsError> {
    let (entries, _) = payload.as_chunks::<MPLS_LABEL_LEN>();
    let mut labels = Vec::new();
    for (index, bytes) in entries.iter().take(max_depth).enumerate() {
        let label = MplsLabel::from_bytes(*bytes);
        let decoded = index + 1;
        if is_invalid_special_purpose(label) {
            return Err(MplsError::InvalidSpecialPurposeLabel {
                value: label.value(),
                decoded,
            });
        }
        if (4..=15).contains(&label.value()) {
            return Err(MplsError::UnsupportedSpecialPurposeLabel {
                value: label.value(),
                decoded,
            });
        }
        labels.push(label);
        if label.bottom_of_stack() {
            let rest = payload.get(decoded * MPLS_LABEL_LEN..).unwrap_or_default();
            return Ok((labels, rest));
        }
    }
    if entries.len() > max_depth {
        return Err(MplsError::StackDepthLimit { max_depth });
    }
    Err(MplsError::TruncatedStack {
        decoded: entries.len(),
    })
}

/// Return the encoded byte length of a validated MPLS label stack
///
/// # Errors
/// Returns [`MplsEncodeError`] when the stack is empty or violates BOS or special-purpose rules
pub fn mpls_stack_encoded_len(labels: &[MplsLabel]) -> Result<usize, MplsEncodeError> {
    let Some((last, prefix)) = labels.split_last() else {
        return Err(MplsEncodeError::EmptyStack);
    };
    for label in prefix {
        if label.bottom_of_stack() {
            return Err(MplsEncodeError::InvalidBottomOfStack);
        }
        if is_invalid_special_purpose(*label) {
            return Err(MplsEncodeError::InvalidSpecialPurposeLabel {
                value: label.value(),
            });
        }
    }
    if !last.bottom_of_stack() {
        return Err(MplsEncodeError::InvalidBottomOfStack);
    }
    if is_invalid_special_purpose(*last) {
        return Err(MplsEncodeError::InvalidSpecialPurposeLabel {
            value: last.value(),
        });
    }
    Ok(labels.len() * MPLS_LABEL_LEN)
}

/// Encode an MPLS label stack into `destination`
///
/// # Errors
/// Returns [`MplsEncodeError`] when the stack is invalid or `destination` is too short
pub fn encode_mpls_stack(
    labels: &[MplsLabel],
    destination: &mut [u8],
) -> Result<usize, MplsEncodeError> {
    let length = mpls_stack_encoded_len(labels)?;
    let Some(mut cursor) = destination.get_mut(..length) else {
        return Err(MplsEncodeError::BufferTooShort {
            needed: length,
            available: destination.len(),
        });
    };
    for label in labels {
        let (slot, rest) = cursor.split_at_mut(MPLS_LABEL_LEN);
        slot.copy_from_slice(&label.to_bytes());
        cursor = rest;
    }
    Ok(length)
}

const fn is_invalid_special_purpose(label: MplsLabel) -> bool {
    (matches!(label.value(), 0 | 2) && !label.bottom_of_stack())
        || (label.value() == 1 && label.bottom_of_stack())
        || label.value() == 3
}
