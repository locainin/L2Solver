//! Canonical MPLS label-stack decoder

use core::fmt;

/// Byte length of one MPLS label-stack entry
pub const MPLS_LABEL_LEN: usize = 4;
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

/// One 32-bit MPLS label-stack entry
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MplsLabel {
    value: u32,
    traffic_class: u8,
    bottom_of_stack: bool,
    ttl: u8,
}

impl MplsLabel {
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

const fn is_invalid_special_purpose(label: MplsLabel) -> bool {
    (matches!(label.value(), 0 | 2) && !label.bottom_of_stack())
        || (label.value() == 1 && label.bottom_of_stack())
        || label.value() == 3
}
