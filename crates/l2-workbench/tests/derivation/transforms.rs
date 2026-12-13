use super::support::{TestResult, run_step, run_steps, step_status};
use l2_workbench::derivation::{DerivationStatus, Operation, Recipe, StepStatus, run};

#[test]
fn repeating_xor_slice_select_and_permute() -> TestResult {
    let cases: &[(&[u8], Operation, &[u8])] = &[
        (
            &[0x10, 0x20, 0x30, 0x40],
            Operation::XorRepeat {
                key: vec![1, 2, 3],
                offset: 1,
            },
            &[0x12, 0x23, 0x31, 0x42],
        ),
        (
            &[0x10, 0x20, 0x30],
            Operation::XorRepeat {
                key: vec![1, 2],
                offset: usize::MAX,
            },
            &[0x12, 0x21, 0x32],
        ),
        (
            b"abcdef",
            Operation::Slice {
                start: 2,
                length: Some(3),
            },
            b"cde",
        ),
        (
            b"abcd",
            Operation::Select {
                indices: vec![3, 0, 3, 1],
            },
            b"dadb",
        ),
    ];
    for (input, op, expected) in cases {
        assert_eq!(run_step(input, op.clone())?.output, *expected);
    }

    let composed = run_steps(
        b"abcd",
        vec![
            Operation::Reverse {},
            Operation::Permute {
                indices: vec![2, 0, 3, 1],
            },
        ],
    )?;
    assert_eq!(composed.output, b"bdac");
    assert_eq!(composed.steps.len(), 2);

    let open_slice: Recipe =
        serde_json::from_str(r#"{"steps":[{"kind":"slice","start":2}],"constraints":[]}"#)?;
    let report = run(b"abcdef", &open_slice)?;
    assert_eq!(report.output, b"cdef");
    let receipt = serde_json::to_value(&report)?;
    assert_eq!(
        receipt.pointer("/steps/0/operation/start"),
        Some(&serde_json::json!(2))
    );
    assert_eq!(receipt.pointer("/steps/0/operation/length"), None);
    Ok(())
}

#[test]
fn invalid_xor_permute_slice_and_select_preserve_input() -> TestResult {
    for op in [
        Operation::XorRepeat {
            key: Vec::new(),
            offset: 0,
        },
        Operation::Permute {
            indices: vec![0, 0, 2],
        },
        Operation::Permute {
            indices: vec![0, 1],
        },
        Operation::Permute {
            indices: vec![0, 1, 3],
        },
        Operation::Slice {
            start: 3,
            length: Some(1),
        },
        Operation::Slice {
            start: usize::MAX,
            length: Some(1),
        },
        Operation::Slice {
            start: 4,
            length: None,
        },
        Operation::Select { indices: vec![3] },
    ] {
        let report = run_step(b"abc", op)?;
        assert_eq!(report.status, DerivationStatus::Failed { step_index: 0 });
        assert_eq!(report.output, b"abc");
        assert!(matches!(
            step_status(&report, 0),
            Some(StepStatus::Failed { .. })
        ));
    }
    Ok(())
}

#[test]
fn byte_add_and_bit_rotation_identities_and_inverses() -> TestResult {
    let input: Vec<_> = (0..=u8::MAX).collect();
    let added = run_step(&input, Operation::ByteAdd { value: 1 })?;
    let expected_add: Vec<_> = input.iter().map(|b| b.wrapping_add(1)).collect();
    assert_eq!(added.output, expected_add);
    assert_eq!(
        run_step(&input, Operation::ByteAdd { value: 0 })?.output,
        input
    );
    assert_eq!(
        run_step(&added.output, Operation::ByteAdd { value: u8::MAX })?.output,
        input
    );
    assert_eq!(
        run_step(&[], Operation::ByteAdd { value: 173 })?.output,
        b""
    );

    let rotated = run_step(&input, Operation::RotateBits { count: u8::MAX })?;
    let expected_rot: Vec<_> = input.iter().map(|b| b.rotate_left(7)).collect();
    assert_eq!(rotated.output, expected_rot);
    assert_eq!(
        run_step(&rotated.output, Operation::RotateBits { count: 1 })?.output,
        input
    );
    assert_eq!(
        run_step(&input, Operation::RotateBits { count: 8 })?.output,
        input
    );
    assert_eq!(
        run_step(&[], Operation::RotateBits { count: 255 })?.output,
        b""
    );
    Ok(())
}
