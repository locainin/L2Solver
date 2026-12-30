//! Bounds shared by every successful occurrence of a contextual recipe

use l2_workbench::derivation::{Base64Padding, Operation, Recipe};

// The current input can be unusually short or padded. Use only dimensions
// fixed by the parent rule and the recipe, never the observed output size
pub(super) fn maximum_output(recipe: &Recipe, fixed_width: Option<usize>) -> Option<usize> {
    let (encoded, decoder) = match recipe.steps.as_slice() {
        [decoder] => (fixed_width?, decoder),
        [Operation::Slice { start, length }, decoder] => {
            let width = match length {
                Some(length) => {
                    let end = start.checked_add(*length)?;
                    if fixed_width.is_some_and(|width| end > width) {
                        return None;
                    }
                    *length
                }
                None => fixed_width?.checked_sub(*start)?,
            };
            (width, decoder)
        }
        _ => return None,
    };
    match decoder {
        Operation::HexDecode {} if encoded.is_multiple_of(2) => Some(encoded / 2),
        Operation::Base64Decode { padding, .. } => {
            let valid = match padding {
                Base64Padding::Required => encoded.is_multiple_of(4),
                Base64Padding::Forbidden => encoded % 4 != 1,
            };
            // Floor(3n/4) without overflow. Padding can only shorten the output
            valid.then_some(encoded - encoded.div_ceil(4))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "../../../../../tests/workbench/recovery_executor/frame_queue/geometry.rs"]
mod tests;
