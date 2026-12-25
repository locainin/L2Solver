use l2_workbench::derivation::{
    Base64Alphabet, Base64Padding, Constraint, HexCase, Operation, Recipe, run,
};

const MAX_RECIPE_INPUT_BYTES: usize = 512;

pub fn exercise(input: &[u8]) {
    let recipe_input = input
        .get(..input.len().min(MAX_RECIPE_INPUT_BYTES))
        .unwrap_or_default();
    let constraints = generated_constraints(recipe_input);

    // Run each operation alone so one rejected encoding cannot skip later paths
    for operation in generated_operations(input, recipe_input) {
        let recipe = Recipe {
            steps: vec![operation],
            constraints: constraints.clone(),
        };
        let report = run(recipe_input, &recipe)
            .unwrap_or_else(|_| panic!("bounded generated recipe exceeded its limits"));
        assert_eq!(report.steps.len(), 1);
        assert_eq!(report.constraints.len(), constraints.len());
        assert!(report.output.len() <= l2_workbench::derivation::MAX_OUTPUT_BYTES);
    }
}

fn generated_constraints(input: &[u8]) -> Vec<Constraint> {
    let prefix = input
        .get(..input.len().min(16))
        .unwrap_or_default()
        .to_vec();
    vec![
        Constraint::Length { bytes: input.len() },
        Constraint::Prefix { bytes: prefix },
        Constraint::Sha256 {
            expected_hex: l2_workbench::sha256(input),
        },
        Constraint::Utf8 {},
        Constraint::Json {},
    ]
}

fn generated_operations(input: &[u8], recipe_input: &[u8]) -> [Operation; 14] {
    let selection = input
        .iter()
        .take(32)
        .map(|byte| usize::from(*byte) % recipe_input.len().saturating_add(1))
        .collect();
    let permutation = (0..recipe_input.len()).rev().collect();
    let bit_indices = input
        .iter()
        .take(32)
        .map(|byte| usize::from(*byte) % recipe_input.len().saturating_mul(8).saturating_add(1))
        .collect();
    let key = input
        .get(..input.len().min(32))
        .unwrap_or_default()
        .to_vec();
    let start = input
        .first()
        .map(|byte| usize::from(*byte) % recipe_input.len().saturating_add(1))
        .unwrap_or_default();
    let slice_length = input.get(1).map_or(recipe_input.len(), |byte| {
        usize::from(*byte) % recipe_input.len().saturating_add(2)
    });
    let alphabet = if input.first().is_some_and(|byte| byte & 1 != 0) {
        Base64Alphabet::UrlSafe
    } else {
        Base64Alphabet::Standard
    };
    let padding = if input.get(1).is_some_and(|byte| byte & 1 != 0) {
        Base64Padding::Forbidden
    } else {
        Base64Padding::Required
    };
    [
        Operation::HexDecode {},
        Operation::HexEncode {
            case: if input.first().is_some_and(|byte| byte & 1 != 0) {
                HexCase::Upper
            } else {
                HexCase::Lower
            },
        },
        Operation::Base64Decode { alphabet, padding },
        Operation::Base64Encode { alphabet, padding },
        Operation::XorRepeat {
            key,
            offset: input.first().map_or(0, |byte| usize::from(*byte)),
        },
        Operation::ByteAdd {
            value: input.first().copied().unwrap_or_default(),
        },
        Operation::RotateBits {
            count: input.get(1).copied().unwrap_or_default(),
        },
        Operation::Slice {
            start,
            length: Some(slice_length),
        },
        Operation::Select { indices: selection },
        Operation::SelectBits {
            indices: bit_indices,
            bits_per_byte: input.get(2).copied().unwrap_or_default() % 10,
        },
        Operation::Reverse {},
        Operation::Permute {
            indices: permutation,
        },
        Operation::GzipDecompress {},
        Operation::ZlibDecompress {},
    ]
}
