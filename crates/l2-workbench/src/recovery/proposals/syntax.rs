use super::{
    assess::CandidateKind,
    model::{TransformEvidence, TransformIneligibility},
};
use crate::derivation::{Base64Alphabet, Base64Padding};

const CLASS_HEX: u8 = 1 << 0;
const CLASS_B64_COMMON: u8 = 1 << 1;
const CLASS_B64_STD: u8 = 1 << 2;
const CLASS_B64_URL: u8 = 1 << 3;
const CLASS_B64_PAD: u8 = 1 << 4;

#[expect(
    clippy::indexing_slicing,
    reason = "const initialization loop bounds index strictly below 256"
)]
const SYNTAX_LUT: [u8; 256] = {
    let mut table = [0_u8; 256];
    let mut index = 0_usize;
    while index < 256 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "loop index is bounded below 256"
        )]
        let byte = index as u8;
        let mut flags = 0_u8;
        if byte.is_ascii_hexdigit() {
            flags |= CLASS_HEX;
        }
        if byte.is_ascii_alphanumeric() {
            flags |= CLASS_B64_COMMON;
        } else if byte == b'+' || byte == b'/' {
            flags |= CLASS_B64_STD;
        } else if byte == b'-' || byte == b'_' {
            flags |= CLASS_B64_URL;
        } else if byte == b'=' {
            flags |= CLASS_B64_PAD;
        }
        table[index] = flags;
        index += 1;
    }
    table
};

pub(super) struct SyntaxScan {
    first_invalid_hex: Option<usize>,
    symbol_count: usize,
    padding_count: usize,
    saw_std_only: bool,
    saw_url_only: bool,
    b64_invalid: bool,
    last_symbol_byte: Option<u8>,
}

impl SyntaxScan {
    #[expect(
        clippy::indexing_slicing,
        reason = "every u8 indexes the 256-entry syntax lookup table"
    )]
    pub(super) fn scan(input: &[u8]) -> Self {
        let mut first_invalid_hex = None;
        let mut hex_done = !input.len().is_multiple_of(2);
        let mut symbol_count = 0_usize;
        let mut padding_count = 0_usize;
        let mut saw_std_only = false;
        let mut saw_url_only = false;
        let mut b64_invalid = false;
        let mut last_symbol_byte = None;

        for (offset, &byte) in input.iter().enumerate() {
            let flags = SYNTAX_LUT[usize::from(byte)];
            if !hex_done && (flags & CLASS_HEX) == 0 {
                first_invalid_hex = Some(offset);
                hex_done = true;
            }
            if !b64_invalid {
                if (flags & CLASS_B64_PAD) != 0 {
                    padding_count += 1;
                    if padding_count > 2 {
                        b64_invalid = true;
                    }
                } else if padding_count > 0 {
                    b64_invalid = true;
                } else if (flags & CLASS_B64_COMMON) != 0 {
                    last_symbol_byte = Some(byte);
                    symbol_count += 1;
                } else if (flags & CLASS_B64_STD) != 0 {
                    saw_std_only = true;
                    b64_invalid = saw_url_only;
                    last_symbol_byte = Some(byte);
                    symbol_count += 1;
                } else if (flags & CLASS_B64_URL) != 0 {
                    saw_url_only = true;
                    b64_invalid = saw_std_only;
                    last_symbol_byte = Some(byte);
                    symbol_count += 1;
                } else {
                    b64_invalid = true;
                }
            }
            if hex_done && b64_invalid {
                break;
            }
        }

        Self {
            first_invalid_hex,
            symbol_count,
            padding_count,
            saw_std_only,
            saw_url_only,
            b64_invalid,
            last_symbol_byte,
        }
    }

    // Invalid alphabet or padding rules out hexadecimal too, since every
    // hex digit is a common Base64 symbol. Retain possible compression headers
    // for full assessment without rescanning the body or checking CRCs twice
    pub(super) fn may_match(&self, input: &[u8]) -> bool {
        !self.b64_invalid || input.starts_with(&[0x1f, 0x8b]) || zlib_header(input).is_ok()
    }

    const fn assess_hex(
        &self,
        input_len: usize,
    ) -> Result<TransformEvidence, TransformIneligibility> {
        if !input_len.is_multiple_of(2) {
            return Err(TransformIneligibility::OddHexLength);
        }
        if let Some(offset) = self.first_invalid_hex {
            return Err(TransformIneligibility::InvalidHexDigit { offset });
        }
        Ok(TransformEvidence::HexSyntax {
            digit_count: input_len,
        })
    }

    fn base64_decoded_length(
        &self,
        input_len: usize,
        alphabet: Base64Alphabet,
        padding: Base64Padding,
    ) -> Option<usize> {
        if self.b64_invalid
            || (alphabet == Base64Alphabet::Standard && self.saw_url_only)
            || (alphabet == Base64Alphabet::UrlSafe && self.saw_std_only)
        {
            return None;
        }
        let symbol_remainder = self.symbol_count % 4;
        if symbol_remainder == 1 {
            return None;
        }
        match padding {
            Base64Padding::Required => {
                if !input_len.is_multiple_of(4) {
                    return None;
                }
                let expected_padding = match symbol_remainder {
                    0 => 0,
                    2 => 2,
                    3 => 1,
                    _ => return None,
                };
                if self.padding_count != expected_padding {
                    return None;
                }
            }
            Base64Padding::Forbidden => {
                if self.padding_count != 0 {
                    return None;
                }
            }
        }

        // Canonical Base64 requires unused bits in the last symbol to be zero
        let unused_bit_mask = match symbol_remainder {
            2 => 0x0f,
            3 => 0x03,
            _ => 0,
        };
        let last_symbol = self
            .last_symbol_byte
            .and_then(|byte| base64_symbol(byte, alphabet));
        if last_symbol.is_some_and(|symbol| symbol & unused_bit_mask != 0) {
            return None;
        }

        let full_groups = (self.symbol_count / 4) * 3;
        let partial_group = (symbol_remainder * 6) / 8;
        full_groups.checked_add(partial_group)
    }
}

pub(super) fn assess(
    input: &[u8],
    syntax_scan: Option<&SyntaxScan>,
    candidate: CandidateKind,
) -> Result<TransformEvidence, TransformIneligibility> {
    let Some(scan) = syntax_scan else {
        return Err(TransformIneligibility::EmptyInput);
    };

    match candidate {
        CandidateKind::Hex => scan.assess_hex(input.len()),
        CandidateKind::Base64 { alphabet, padding } => {
            let decoded_bytes = scan
                .base64_decoded_length(input.len(), alphabet, padding)
                .ok_or(TransformIneligibility::InvalidBase64Syntax)?;
            Ok(TransformEvidence::Base64Syntax {
                alphabet,
                padding,
                encoded_bytes: input.len(),
                decoded_bytes,
            })
        }
        CandidateKind::Gzip => gzip_header(input),
        CandidateKind::Zlib => zlib_header(input),
    }
}

fn base64_symbol(byte: u8, alphabet: Base64Alphabet) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' if alphabet == Base64Alphabet::Standard => Some(62),
        b'/' if alphabet == Base64Alphabet::Standard => Some(63),
        b'-' if alphabet == Base64Alphabet::UrlSafe => Some(62),
        b'_' if alphabet == Base64Alphabet::UrlSafe => Some(63),
        _ => None,
    }
}

fn gzip_header(input: &[u8]) -> Result<TransformEvidence, TransformIneligibility> {
    let invalid_header = || TransformIneligibility::InvalidGzipHeader;
    if input.len() < 10 || input.first() != Some(&0x1f) || input.get(1) != Some(&0x8b) {
        return Err(invalid_header());
    }
    if input.get(2) != Some(&8) {
        return Err(invalid_header());
    }

    let flags = input.get(3).copied().ok_or_else(invalid_header)?;
    if flags & 0xe0 != 0 {
        return Err(invalid_header());
    }

    let mut cursor = 10_usize;
    if flags & 0x04 != 0 {
        let extra_length_end = cursor.checked_add(2).ok_or_else(invalid_header)?;
        let extra_length_bytes = input
            .get(cursor..extra_length_end)
            .ok_or_else(invalid_header)?;
        let extra_length = usize::from(*extra_length_bytes.first().ok_or_else(invalid_header)?)
            | (usize::from(*extra_length_bytes.get(1).ok_or_else(invalid_header)?) << 8);
        let extra_end = extra_length_end
            .checked_add(extra_length)
            .ok_or_else(invalid_header)?;
        input
            .get(extra_length_end..extra_end)
            .ok_or_else(invalid_header)?;
        cursor = extra_end;
    }

    if flags & 0x08 != 0 {
        cursor = after_zero_terminated_field(input, cursor).ok_or_else(invalid_header)?;
    }
    if flags & 0x10 != 0 {
        cursor = after_zero_terminated_field(input, cursor).ok_or_else(invalid_header)?;
    }

    let header_crc_checked = flags & 0x02 != 0;
    if header_crc_checked {
        let checksum_end = cursor.checked_add(2).ok_or_else(invalid_header)?;
        let checksum_bytes = input.get(cursor..checksum_end).ok_or_else(invalid_header)?;
        let expected = u16::from_le_bytes([
            *checksum_bytes.first().ok_or_else(invalid_header)?,
            *checksum_bytes.get(1).ok_or_else(invalid_header)?,
        ]);
        let header_bytes = input.get(..cursor).ok_or_else(invalid_header)?;
        let [crc_low, crc_high, _, _] = crc32fast::hash(header_bytes).to_le_bytes();
        let actual = u16::from_le_bytes([crc_low, crc_high]);
        if actual != expected {
            return Err(invalid_header());
        }
        cursor = checksum_end;
    }

    Ok(TransformEvidence::GzipHeader {
        header_bytes: cursor,
        flags,
        header_crc_checked,
    })
}

fn after_zero_terminated_field(input: &[u8], start: usize) -> Option<usize> {
    let field = input.get(start..)?;
    let terminator_offset = field.iter().position(|byte| *byte == 0)?;
    start.checked_add(terminator_offset)?.checked_add(1)
}

fn zlib_header(input: &[u8]) -> Result<TransformEvidence, TransformIneligibility> {
    let invalid_header = || TransformIneligibility::InvalidZlibHeader;
    let cmf = input.first().copied().ok_or_else(invalid_header)?;
    let flg = input.get(1).copied().ok_or_else(invalid_header)?;
    let compression_method = cmf & 0x0f;
    let window_size_info = cmf >> 4;
    let header_word = (u16::from(cmf) << 8) | u16::from(flg);

    if compression_method != 8 || window_size_info > 7 || header_word % 31 != 0 {
        return Err(invalid_header());
    }

    let dictionary_id = if flg & 0x20 != 0 {
        let bytes = input.get(2..6).ok_or_else(invalid_header)?;
        Some(u32::from_be_bytes([
            *bytes.first().ok_or_else(invalid_header)?,
            *bytes.get(1).ok_or_else(invalid_header)?,
            *bytes.get(2).ok_or_else(invalid_header)?,
            *bytes.get(3).ok_or_else(invalid_header)?,
        ]))
    } else {
        None
    };

    Ok(TransformEvidence::ZlibHeader {
        cmf,
        flg,
        dictionary_id,
    })
}
