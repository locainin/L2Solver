//! Geometry must bound every successful sibling sharing the same recipe

use super::maximum_output;
use l2_workbench::derivation::{Base64Alphabet, Base64Padding, Operation, Recipe};

fn recipe(steps: Vec<Operation>) -> Recipe {
    Recipe {
        steps,
        constraints: Vec::new(),
    }
}

fn decode(padding: Base64Padding) -> Operation {
    Operation::Base64Decode {
        alphabet: Base64Alphabet::Standard,
        padding,
    }
}

#[test]
fn unpadded_siblings_can_be_longer_than_padded_samples() {
    let required = recipe(vec![decode(Base64Padding::Required)]);
    let forbidden = recipe(vec![decode(Base64Padding::Forbidden)]);
    // A 4-byte recipe may decode YQ== to one byte or YWJj to three
    assert_eq!(maximum_output(&required, Some(4)), Some(3));
    assert_eq!(maximum_output(&required, Some(3)), None);
    for (width, expected) in [
        (1, None),
        (2, Some(1)),
        (3, Some(2)),
        (4, Some(3)),
        (7, Some(5)),
        (8, Some(6)),
    ] {
        assert_eq!(maximum_output(&forbidden, Some(width)), expected);
    }
    assert_eq!(
        maximum_output(&forbidden, Some(usize::MAX)),
        Some(usize::MAX - usize::MAX.div_ceil(4))
    );
}

#[test]
fn variable_width_frames_require_a_bounded_slice() {
    let hex = Operation::HexDecode {};
    let fixed = recipe(vec![hex.clone()]);
    assert_eq!(maximum_output(&fixed, None), None);
    assert_eq!(maximum_output(&fixed, Some(5)), None);
    assert_eq!(maximum_output(&fixed, Some(6)), Some(3));
    let bounded = recipe(vec![
        Operation::Slice {
            start: 6,
            length: Some(4),
        },
        hex.clone(),
    ]);
    assert_eq!(maximum_output(&bounded, None), Some(2));
    assert_eq!(maximum_output(&bounded, Some(9)), None);
    let suffix = recipe(vec![
        Operation::Slice {
            start: 2,
            length: None,
        },
        hex,
    ]);
    assert_eq!(maximum_output(&suffix, Some(8)), Some(3));
    assert_eq!(maximum_output(&suffix, None), None);
    let invalid = recipe(vec![
        Operation::Slice {
            start: usize::MAX,
            length: Some(2),
        },
        decode(Base64Padding::Forbidden),
    ]);
    assert_eq!(maximum_output(&invalid, None), None);
    assert_eq!(
        maximum_output(&recipe(vec![Operation::GzipDecompress {}]), Some(64)),
        None
    );
}
