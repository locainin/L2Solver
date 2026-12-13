use super::support::{TestResult, recipe, run_step, run_steps, step_status};
use l2_workbench::derivation::{
    BitRemainder, DerivationError, DerivationStatus, MAX_RECIPE_PARAMETER_BYTES, Operation,
    StepFailure, StepStatus, run,
};

const fn select_bits(indices: Vec<usize>, bits_per_byte: u8) -> Operation {
    Operation::SelectBits {
        indices,
        bits_per_byte,
    }
}

const fn select_range(
    start_bit: usize,
    bit_count: usize,
    stride_bits: usize,
    phase: usize,
    bits_per_byte: u8,
    remainder: BitRemainder,
) -> Operation {
    Operation::SelectBitRange {
        start_bit,
        bit_count,
        stride_bits,
        phase,
        bits_per_byte,
        remainder,
    }
}

type BitCase<'a> = (&'a [u8], Vec<usize>, u8, &'a [u8]);

#[test]
fn bit_selection_widths_and_reordered_positions() -> TestResult {
    let cases: &[BitCase<'_>] = &[
        (
            &[0b1011_0010, 0b0110_1001],
            vec![0, 2, 4, 7, 8, 9, 11, 15],
            4,
            &[0b1100, 0b0101],
        ),
        (
            &[0b1011_0010],
            (0..8).collect(),
            1,
            &[1, 0, 1, 1, 0, 0, 1, 0],
        ),
        (&[0b1011_0010], (0..7).collect(), 7, &[0b101_1001]),
        (&[0b1011_0010], (0..8).collect(), 8, &[0b1011_0010]),
        (
            &[0b1000_0001, 0b0110_0101],
            vec![15, 0, 15, 8, 6, 0, 8, 1],
            4,
            &[0b1110, 0b0100],
        ),
    ];
    for (input, indices, bits_per_byte, expected) in cases {
        let report = run_step(input, select_bits(indices.clone(), *bits_per_byte))?;
        assert_eq!(report.output, *expected);
    }
    for bits_per_byte in [1, 7, 8] {
        for input in [b"input".as_slice(), &[]] {
            let report = run_step(input, select_bits(Vec::new(), bits_per_byte))?;
            assert_eq!(report.status, DerivationStatus::Completed);
            assert_eq!(report.output, b"");
        }
    }
    Ok(())
}

#[test]
fn bit_selection_invalid_widths_groups_and_bounds() -> TestResult {
    for bits_per_byte in [0, 9, u8::MAX] {
        let report = run_step(b"input", select_bits(Vec::new(), bits_per_byte))?;
        assert_eq!(report.status, DerivationStatus::Failed { step_index: 0 });
        assert_eq!(report.output, b"input");
        assert!(matches!(
            step_status(&report, 0),
            Some(StepStatus::Failed {
                error: StepFailure::InvalidBitsPerByte { bits_per_byte: v }
            }) if *v == bits_per_byte
        ));
    }

    let incomplete = run_step(&[0b1011_0010], select_bits(vec![0, 1, 2], 2))?;
    assert_eq!(
        incomplete.status,
        DerivationStatus::Failed { step_index: 0 }
    );
    assert_eq!(incomplete.output, [0b1011_0010]);
    assert_eq!(
        step_status(&incomplete, 0),
        Some(&StepStatus::Failed {
            error: StepFailure::IncompleteBitGroup {
                selected_bits: 3,
                bits_per_byte: 2,
            }
        })
    );

    for (input, index, input_bits) in [
        (&[0b1000_0001][..], 8, 8),
        (&[0b1000_0001][..], usize::MAX, 8),
        (&[][..], 0, 0),
    ] {
        let report = run_step(input, select_bits(vec![index], 1))?;
        assert_eq!(report.status, DerivationStatus::Failed { step_index: 0 });
        assert_eq!(report.output, input);
        assert_eq!(
            step_status(&report, 0),
            Some(&StepStatus::Failed {
                error: StepFailure::BitSelectionOutOfBounds { index, input_bits }
            })
        );
    }

    let skipped = run_steps(
        b"bits",
        vec![select_bits(vec![0], 2), Operation::Reverse {}],
    )?;
    assert_eq!(skipped.status, DerivationStatus::Failed { step_index: 0 });
    assert_eq!(skipped.output, b"bits");
    assert_eq!(
        step_status(&skipped, 1),
        Some(&StepStatus::Skipped { after_step: 0 })
    );
    Ok(())
}

#[test]
fn compact_bit_range_stride_remainder_and_failures() -> TestResult {
    let strided = run_step(
        &[0b1011_0010, 0b0110_1001],
        select_range(0, 16, 2, 1, 4, BitRemainder::Reject),
    )?;
    assert_eq!(strided.output, [0b0100, 0b1001]);

    for (remainder, expected) in [
        (BitRemainder::Drop, [0b10].as_slice()),
        (BitRemainder::ZeroFill, &[0b10, 0b10]),
        (BitRemainder::OneFill, &[0b10, 0b11]),
    ] {
        let report = run_step(&[0b1011_0010], select_range(0, 3, 1, 0, 2, remainder))?;
        assert_eq!(report.output, expected);
    }

    for op in [
        select_range(0, 4, 0, 0, 1, BitRemainder::Reject),
        select_range(0, 4, 2, 2, 1, BitRemainder::Reject),
    ] {
        let report = run_step(&[0xff], op)?;
        assert_eq!(report.status, DerivationStatus::Failed { step_index: 0 });
    }

    let incomplete = run_step(
        &[0b1011_0010],
        select_range(0, 3, 1, 0, 2, BitRemainder::Reject),
    )?;
    assert_eq!(
        step_status(&incomplete, 0),
        Some(&StepStatus::Failed {
            error: StepFailure::IncompleteBitGroup {
                selected_bits: 3,
                bits_per_byte: 2,
            }
        })
    );

    let oob = run_step(&[0xff], select_range(7, 2, 1, 0, 1, BitRemainder::Reject))?;
    assert!(matches!(
        step_status(&oob, 0),
        Some(StepStatus::Failed {
            error: StepFailure::BitRangeOutOfBounds { .. }
        })
    ));
    Ok(())
}

#[test]
fn bit_selection_recipe_parameter_limit() {
    let index_count = MAX_RECIPE_PARAMETER_BYTES / std::mem::size_of::<usize>() + 1;
    assert_eq!(
        run(b"", &recipe(vec![select_bits(vec![0; index_count], 1)])),
        Err(DerivationError::RecipeParametersTooLarge {
            limit: MAX_RECIPE_PARAMETER_BYTES,
        })
    );
}
