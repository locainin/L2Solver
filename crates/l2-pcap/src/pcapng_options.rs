//! Bounded, endian-aware PCAPNG option visiting

use crate::Error;
use crate::header::{ByteOrder, decode_u16, field};

const MAX_OPTIONS: u32 = 128;

#[derive(Clone, Copy)]
pub enum OptionScope {
    Section,
    Interface,
    PacketBlock,
    EnhancedPacket,
    InterfaceStatistics,
}

#[derive(Clone, Copy)]
struct OptionRule {
    exact_length: Option<usize>,
    minimum_length: Option<usize>,
    repeatable: bool,
}

impl OptionRule {
    const fn exact(length: usize) -> Self {
        Self {
            exact_length: Some(length),
            minimum_length: None,
            repeatable: false,
        }
    }

    const fn exact_repeatable(length: usize) -> Self {
        Self {
            exact_length: Some(length),
            minimum_length: None,
            repeatable: true,
        }
    }

    const fn min(length: usize) -> Self {
        Self {
            exact_length: None,
            minimum_length: Some(length),
            repeatable: false,
        }
    }

    const fn min_repeatable(length: usize) -> Self {
        Self {
            exact_length: None,
            minimum_length: Some(length),
            repeatable: true,
        }
    }

    const fn any() -> Self {
        Self {
            exact_length: None,
            minimum_length: None,
            repeatable: false,
        }
    }

    const fn any_repeatable() -> Self {
        Self {
            exact_length: None,
            minimum_length: None,
            repeatable: true,
        }
    }
}

struct OptionSpan {
    code: u16,
    length: usize,
    option_end: usize,
    value_end: usize,
    value_start: usize,
}

/// Validate and stream options without allocating per-option buffers
pub fn visit_options(
    block_type: u32,
    bytes: &[u8],
    scope: OptionScope,
    order: ByteOrder,
    mut visit: impl FnMut(u16, &[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut cursor = 0;
    let mut option_count: u32 = 0;
    // All non-repeatable known option codes are below 64, so a u64 bitmask tracks duplicates
    let mut seen_non_repeatable: u64 = 0;
    let mut terminated = false;
    // Count headers before visiting values so empty options still consume the budget
    while cursor < bytes.len() {
        option_count += 1;
        if option_count > MAX_OPTIONS {
            return Err(Error::OptionLimitExceeded { limit: MAX_OPTIONS });
        }
        let span = option_span(bytes, cursor, order)?;
        // The terminator must be final and zero-length
        if span.code == 0 {
            validate_terminator(block_type, bytes.len(), &span)?;
            terminated = true;
            break;
        }
        validate_known_option(
            block_type,
            &span,
            option_rule(span.code, scope),
            &mut seen_non_repeatable,
        )?;
        let value = bytes
            .get(span.value_start..span.value_end)
            .ok_or(Error::InvalidHeaderLayout)?;
        visit(span.code, value)?;
        cursor = span.option_end;
    }
    if !bytes.is_empty() && !terminated {
        return Err(Error::MissingOptionTerminator { block_type });
    }
    Ok(())
}

fn option_span(bytes: &[u8], cursor: usize, order: ByteOrder) -> Result<OptionSpan, Error> {
    let header_end = cursor.checked_add(4).ok_or(Error::InvalidHeaderLayout)?;
    if header_end > bytes.len() {
        return Err(Error::UnexpectedEof {
            section: "PCAPNG option header",
            expected: header_end,
            received: bytes.len(),
        });
    }
    let code = decode_u16(field::<2>(bytes, cursor)?, order);
    let length = usize::from(decode_u16(field::<2>(bytes, cursor + 2)?, order));
    // Advertised and aligned lengths are checked independently
    let value_end = header_end
        .checked_add(length)
        .ok_or(Error::InvalidHeaderLayout)?;
    let option_end = header_end
        .checked_add(padded_length(length)?)
        .ok_or(Error::InvalidHeaderLayout)?;
    if option_end > bytes.len() {
        return Err(Error::UnexpectedEof {
            section: "PCAPNG option value",
            expected: option_end,
            received: bytes.len(),
        });
    }
    Ok(OptionSpan {
        code,
        length,
        option_end,
        value_end,
        value_start: header_end,
    })
}

const fn validate_terminator(
    block_type: u32,
    input_length: usize,
    span: &OptionSpan,
) -> Result<(), Error> {
    if span.length != 0 {
        return Err(Error::InvalidOptionLength {
            block_type,
            code: span.code,
            length: span.length,
            expected: Some(0),
            minimum: None,
        });
    }
    if span.option_end != input_length {
        return Err(Error::OptionAfterTerminator { block_type });
    }
    Ok(())
}

const fn validate_known_option(
    block_type: u32,
    span: &OptionSpan,
    rule: Option<OptionRule>,
    seen_non_repeatable: &mut u64,
) -> Result<(), Error> {
    // Unknown options remain evidence while known options receive semantic checks
    let Some(rule) = rule else {
        return Ok(());
    };
    if !rule.repeatable {
        let Some(bit) = 1_u64.checked_shl(span.code as u32) else {
            return Err(Error::InvalidHeaderLayout);
        };
        if *seen_non_repeatable & bit != 0 {
            return Err(Error::DuplicateOption {
                block_type,
                code: span.code,
            });
        }
        *seen_non_repeatable |= bit;
    }
    if let Some(expected) = rule.exact_length
        && span.length != expected
    {
        return Err(Error::InvalidOptionLength {
            block_type,
            code: span.code,
            length: span.length,
            expected: Some(expected),
            minimum: None,
        });
    }
    if let Some(minimum) = rule.minimum_length
        && span.length < minimum
    {
        return Err(Error::InvalidOptionLength {
            block_type,
            code: span.code,
            length: span.length,
            expected: None,
            minimum: Some(minimum),
        });
    }
    Ok(())
}

pub const fn is_known_option(code: u16, scope: OptionScope) -> bool {
    option_rule(code, scope).is_some()
}

const fn option_rule(code: u16, scope: OptionScope) -> Option<OptionRule> {
    // Common option codes keep the same meaning in every supported block
    match code {
        1 => return Some(OptionRule::any_repeatable()),
        2988 | 2989 | 19372 | 19373 => return Some(OptionRule::min_repeatable(4)),
        _ => {}
    }
    match scope {
        OptionScope::Section => match code {
            2..=4 => Some(OptionRule::any()),
            _ => None,
        },
        OptionScope::Interface => match code {
            2 | 3 | 12 | 15 | 18 => Some(OptionRule::any()),
            4 => Some(OptionRule::exact_repeatable(8)),
            5 => Some(OptionRule::exact_repeatable(17)),
            6 => Some(OptionRule::exact(6)),
            7 | 8 | 14 | 16 | 17 => Some(OptionRule::exact(8)),
            9 | 13 => Some(OptionRule::exact(1)),
            10 => Some(OptionRule::exact(4)),
            11 => Some(OptionRule::min(1)),
            _ => None,
        },
        OptionScope::PacketBlock => match code {
            2 => Some(OptionRule::exact(4)),
            3 => Some(OptionRule::min_repeatable(1)),
            _ => None,
        },
        OptionScope::EnhancedPacket => match code {
            2 | 6 => Some(OptionRule::exact(4)),
            3 | 7 => Some(OptionRule::min_repeatable(1)),
            4 | 5 | 8 => Some(OptionRule::exact(8)),
            _ => None,
        },
        OptionScope::InterfaceStatistics => match code {
            2..=8 => Some(OptionRule::exact(8)),
            _ => None,
        },
    }
}

pub fn padded_length(length: usize) -> Result<usize, Error> {
    // PCAPNG aligns option and packet data to four bytes without wraparound
    length
        .checked_add(3)
        .map(|value| value & !3)
        .ok_or_else(|| Error::LengthOverflow {
            length: u32::try_from(length).unwrap_or(u32::MAX),
        })
}
