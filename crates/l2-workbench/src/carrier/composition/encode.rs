use super::model::{
    CompositionEncoding, CompositionField, CompositionPart, CompositionRecipe, LengthArithmetic,
    MAX_COMPOSITION_PARTS, PartialBytePadding,
};
use crate::carrier::{
    BitOrder, NumericByteOrder,
    model::{CarrierError, FieldWidth, Rule, TimingStatus, Value},
};
use std::collections::HashSet;

pub(super) enum SelectedValue<'a> {
    Bytes(&'a [u8]),
    Unsigned(u64),
    Bits(Vec<u8>),
}

pub(super) fn validate_recipe(recipe: &CompositionRecipe) -> Result<(), CarrierError> {
    if recipe.parts.is_empty() || recipe.parts.len() > MAX_COMPOSITION_PARTS {
        return Err(CarrierError::InvalidCompositionRecipe);
    }
    for part in &recipe.parts {
        let mut sample_ids = HashSet::with_capacity(part.sample_ids.len());
        if part.sample_ids.is_empty()
            || part
                .sample_ids
                .iter()
                .any(|sample_id| *sample_id == 0 || !sample_ids.insert(*sample_id))
        {
            return Err(CarrierError::InvalidCompositionRecipe);
        }
        validate_part(part)?;
    }
    Ok(())
}

const fn validate_part(part: &CompositionPart) -> Result<(), CarrierError> {
    let rule_matches = matches!(
        (&part.rule, part.field),
        (Rule::Bytes, CompositionField::Bytes)
            | (Rule::Bits { .. }, CompositionField::Bits)
            | (
                Rule::MessageLength
                    | Rule::LengthField { .. }
                    | Rule::Sequence
                    | Rule::OrderField { .. },
                CompositionField::Unsigned,
            )
            | (Rule::Capitalization, CompositionField::Capitalization)
            | (
                Rule::DnsLabels { .. },
                CompositionField::DnsRaw | CompositionField::DnsComparison,
            )
            | (
                Rule::Timing,
                CompositionField::TimingDeltaTicks
                    | CompositionField::TimingFromSequence
                    | CompositionField::TimingToSequence
                    | CompositionField::TimingFromTicks
                    | CompositionField::TimingToTicks,
            )
    );
    let encoding_matches = match part.field {
        CompositionField::Bytes | CompositionField::DnsRaw | CompositionField::DnsComparison => {
            matches!(part.encoding, CompositionEncoding::Bytes)
        }
        CompositionField::Unsigned
        | CompositionField::TimingDeltaTicks
        | CompositionField::TimingFromSequence
        | CompositionField::TimingToSequence
        | CompositionField::TimingFromTicks
        | CompositionField::TimingToTicks => match part.encoding {
            CompositionEncoding::Unsigned { .. } => true,
            CompositionEncoding::LengthArithmetic { .. } => {
                matches!(part.rule, Rule::MessageLength | Rule::LengthField { .. })
            }
            CompositionEncoding::Bytes | CompositionEncoding::Bits { .. } => false,
        },
        CompositionField::Bits | CompositionField::Capitalization => {
            matches!(part.encoding, CompositionEncoding::Bits { .. })
        }
    };
    if !rule_matches || !encoding_matches {
        return Err(CarrierError::InvalidCompositionEncoding);
    }
    Ok(())
}

pub(super) fn select_field(
    value: &Value,
    field: CompositionField,
) -> Result<Option<(SelectedValue<'_>, Option<usize>)>, CarrierError> {
    let selected = match (value, field) {
        (Value::Bytes { bytes }, CompositionField::Bytes) => (SelectedValue::Bytes(bytes), None),
        (Value::Unsigned { value }, CompositionField::Unsigned) => {
            (SelectedValue::Unsigned(*value), None)
        }
        (
            Value::Bits {
                bit_length, packed, ..
            },
            CompositionField::Bits,
        ) => {
            let Some(length) = usize::try_from(*bit_length).ok() else {
                return Ok(None);
            };
            let Some(bits) = unpack_bits(packed, length) else {
                return Ok(None);
            };
            (SelectedValue::Bits(bits), Some(length))
        }
        (Value::DnsLabel { raw, .. }, CompositionField::DnsRaw) => {
            (SelectedValue::Bytes(raw), None)
        }
        (Value::DnsLabel { comparison, .. }, CompositionField::DnsComparison) => {
            (SelectedValue::Bytes(comparison), None)
        }
        (Value::Capitalization { pattern }, CompositionField::Capitalization) => {
            (SelectedValue::Bits(pattern.clone()), Some(pattern.len()))
        }
        (
            Value::Timing {
                delta_ticks: Some(value),
                status: TimingStatus::Measured,
                ..
            },
            CompositionField::TimingDeltaTicks,
        )
        | (
            Value::Timing {
                from_sequence: Some(value),
                ..
            },
            CompositionField::TimingFromSequence,
        )
        | (
            Value::Timing {
                to_sequence: Some(value),
                ..
            },
            CompositionField::TimingToSequence,
        )
        | (
            Value::Timing {
                from_ticks: Some(value),
                ..
            },
            CompositionField::TimingFromTicks,
        )
        | (
            Value::Timing {
                to_ticks: Some(value),
                ..
            },
            CompositionField::TimingToTicks,
        ) => (SelectedValue::Unsigned(*value), None),
        (
            Value::Timing { .. },
            CompositionField::TimingDeltaTicks
            | CompositionField::TimingFromSequence
            | CompositionField::TimingToSequence
            | CompositionField::TimingFromTicks
            | CompositionField::TimingToTicks,
        ) => return Ok(None),
        _ => return Err(CarrierError::InvalidCompositionEncoding),
    };
    Ok(Some(selected))
}

fn unpack_bits(packed: &[u8], bit_length: usize) -> Option<Vec<u8>> {
    let expected_length = bit_length.checked_add(7)?.checked_div(8)?;
    if packed.len() != expected_length {
        return None;
    }
    let mut bits = Vec::with_capacity(bit_length);
    for index in 0..bit_length {
        let byte = packed.get(index / 8).copied()?;
        bits.push((byte >> (7 - index % 8)) & 1);
    }
    Some(bits)
}

pub(super) fn encode_value(
    value: SelectedValue<'_>,
    encoding: CompositionEncoding,
) -> Result<Vec<u8>, CarrierError> {
    match (value, encoding) {
        (SelectedValue::Bytes(bytes), CompositionEncoding::Bytes) => Ok(bytes.to_vec()),
        (SelectedValue::Unsigned(value), CompositionEncoding::Unsigned { width, byte_order }) => {
            encode_unsigned(value, width, byte_order)
        }
        (
            SelectedValue::Unsigned(value),
            CompositionEncoding::LengthArithmetic {
                operation,
                operand,
                width,
                byte_order,
            },
        ) => encode_unsigned(
            apply_length_arithmetic(value, operation, operand)?,
            width,
            byte_order,
        ),
        (SelectedValue::Bits(bits), CompositionEncoding::Bits { order, padding }) => {
            encode_bits(&bits, order, padding)
        }
        _ => Err(CarrierError::InvalidCompositionEncoding),
    }
}

fn apply_length_arithmetic(
    value: u64,
    operation: LengthArithmetic,
    operand: u64,
) -> Result<u64, CarrierError> {
    match operation {
        LengthArithmetic::Add => value
            .checked_add(operand)
            .ok_or(CarrierError::CompositionOverflow),
        LengthArithmetic::Subtract => value
            .checked_sub(operand)
            .ok_or(CarrierError::CompositionOverflow),
        LengthArithmetic::Multiply => value
            .checked_mul(operand)
            .ok_or(CarrierError::CompositionOverflow),
        LengthArithmetic::Divide => value
            .checked_div(operand)
            .ok_or(CarrierError::CompositionArithmetic),
    }
}

fn encode_unsigned(
    value: u64,
    width: FieldWidth,
    byte_order: NumericByteOrder,
) -> Result<Vec<u8>, CarrierError> {
    let byte_count = width.bytes();
    let bit_count = byte_count
        .checked_mul(8)
        .ok_or(CarrierError::CompositionOverflow)?;
    if bit_count < 64 && value >= (1_u64 << bit_count) {
        return Err(CarrierError::CompositionOverflow);
    }
    let bytes = match byte_order {
        NumericByteOrder::BigEndian => value.to_be_bytes(),
        NumericByteOrder::LittleEndian => value.to_le_bytes(),
    };
    let range = match byte_order {
        NumericByteOrder::BigEndian => (8 - byte_count)..8,
        NumericByteOrder::LittleEndian => 0..byte_count,
    };
    Ok(bytes
        .get(range)
        .ok_or(CarrierError::InvalidCompositionEncoding)?
        .to_vec())
}

fn encode_bits(
    bits: &[u8],
    order: BitOrder,
    padding: PartialBytePadding,
) -> Result<Vec<u8>, CarrierError> {
    if bits.iter().any(|bit| *bit > 1) {
        return Err(CarrierError::InvalidCompositionEncoding);
    }
    let remainder = bits.len() % 8;
    if remainder != 0 && padding == PartialBytePadding::Reject {
        return Err(CarrierError::InvalidCompositionEncoding);
    }
    let output_len = bits
        .len()
        .checked_add(7)
        .and_then(|length| length.checked_div(8))
        .ok_or(CarrierError::CompositionOverflow)?;
    let mut output = vec![0_u8; output_len];
    for (index, bit) in bits.iter().copied().enumerate() {
        let byte = output
            .get_mut(index / 8)
            .ok_or(CarrierError::CompositionOverflow)?;
        let shift = bit_shift(index % 8, order)?;
        *byte |= bit << shift;
    }
    if remainder != 0 && padding == PartialBytePadding::OneFill {
        fill_padding(output.last_mut(), remainder, order)?;
    }
    Ok(output)
}

fn bit_shift(position: usize, order: BitOrder) -> Result<u32, CarrierError> {
    let position = u32::try_from(position).map_err(|_| CarrierError::CompositionOverflow)?;
    match order {
        BitOrder::MostSignificantFirst => Ok(7 - position),
        BitOrder::LeastSignificantFirst => Ok(position),
    }
}

fn fill_padding(
    byte: Option<&mut u8>,
    used_bits: usize,
    order: BitOrder,
) -> Result<(), CarrierError> {
    let byte = byte.ok_or(CarrierError::CompositionOverflow)?;
    for position in used_bits..8 {
        let shift = bit_shift(position, order)?;
        *byte |= 1 << shift;
    }
    Ok(())
}
