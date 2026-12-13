use super::support::{TestResult, constrained, constraint_status, gzip, recipe, step_status};
use l2_workbench::derivation::{
    Constraint, ConstraintStatus, DerivationError, DerivationLimits, DerivationStatus,
    MAX_CONSTRAINTS, MAX_INPUT_BYTES, MAX_INTERMEDIATE_BYTES, MAX_OUTPUT_BYTES,
    MAX_RECIPE_PARAMETER_BYTES, MAX_STEPS, Operation, StepFailure, StepStatus, run,
    run_with_limits,
};

#[test]
fn oversized_input_steps_constraints_and_parameters() {
    assert_eq!(
        run(&vec![0_u8; MAX_INPUT_BYTES + 1], &recipe(Vec::new())),
        Err(DerivationError::InputTooLong {
            length: MAX_INPUT_BYTES + 1,
            limit: MAX_INPUT_BYTES,
        })
    );
    assert_eq!(
        run(
            b"input",
            &recipe(vec![Operation::Reverse {}; MAX_STEPS + 1])
        ),
        Err(DerivationError::TooManySteps {
            count: MAX_STEPS + 1,
            limit: MAX_STEPS,
        })
    );
    assert_eq!(
        run(
            b"input",
            &constrained(Vec::new(), vec![Constraint::Utf8 {}; MAX_CONSTRAINTS + 1]),
        ),
        Err(DerivationError::TooManyConstraints {
            count: MAX_CONSTRAINTS + 1,
            limit: MAX_CONSTRAINTS,
        })
    );

    let index_count = MAX_RECIPE_PARAMETER_BYTES / std::mem::size_of::<usize>() + 1;
    let prefix_len = MAX_RECIPE_PARAMETER_BYTES / 2 + 1;
    for rec in [
        recipe(vec![Operation::Select {
            indices: vec![0; index_count],
        }]),
        constrained(
            Vec::new(),
            vec![
                Constraint::Prefix {
                    bytes: vec![0; prefix_len],
                },
                Constraint::Prefix {
                    bytes: vec![0; prefix_len],
                },
            ],
        ),
    ] {
        assert_eq!(
            run(b"", &rec),
            Err(DerivationError::RecipeParametersTooLarge {
                limit: MAX_RECIPE_PARAMETER_BYTES,
            })
        );
    }
}

#[test]
fn cumulative_intermediate_budget_later_steps() -> TestResult {
    let input = vec![b'x'; MAX_OUTPUT_BYTES];
    let step_count = MAX_INTERMEDIATE_BYTES / MAX_OUTPUT_BYTES + 1;
    let report = run(&input, &recipe(vec![Operation::Reverse {}; step_count]))?;
    assert_eq!(
        report.status,
        DerivationStatus::Failed {
            step_index: step_count - 1
        }
    );
    assert_eq!(report.intermediate_bytes, MAX_INTERMEDIATE_BYTES);
    assert_eq!(report.output.len(), MAX_OUTPUT_BYTES);
    assert_eq!(report.steps.len(), step_count);
    assert!(
        report
            .steps
            .iter()
            .take(step_count - 1)
            .all(|step| matches!(step.status, StepStatus::Applied))
    );
    assert!(matches!(
        report.steps.last().map(|step| &step.status),
        Some(StepStatus::Failed { .. })
    ));
    Ok(())
}

#[test]
fn explicit_runtime_limits_and_work_budget() -> TestResult {
    let input = vec![b'x'; MAX_OUTPUT_BYTES + 1];
    let report = run_with_limits(
        &input,
        &constrained(
            vec![Operation::Reverse {}],
            vec![Constraint::Length { bytes: input.len() }],
        ),
        DerivationLimits {
            max_input_bytes: input.len(),
            max_output_bytes: input.len(),
            max_intermediate_bytes: input.len(),
            ..DerivationLimits::default()
        },
    )?;
    assert_eq!(
        report.output,
        input.iter().rev().copied().collect::<Vec<_>>()
    );
    assert!(matches!(
        constraint_status(&report, 0),
        Some(ConstraintStatus::Satisfied)
    ));

    let compressed = gzip(&vec![b'a'; 4096])?;
    let bounded = run_with_limits(
        &compressed,
        &constrained(
            vec![Operation::GzipDecompress {}],
            vec![Constraint::Length { bytes: 4096 }],
        ),
        DerivationLimits {
            max_input_bytes: compressed.len(),
            max_output_bytes: 1024,
            max_intermediate_bytes: 4096,
            ..DerivationLimits::default()
        },
    )?;
    assert_eq!(
        step_status(&bounded, 0),
        Some(&StepStatus::Failed {
            error: StepFailure::OutputLimitExceeded { limit: 1024 }
        })
    );

    let work = run_with_limits(
        b"four",
        &recipe(vec![Operation::Reverse {}]),
        DerivationLimits {
            max_work_bytes: 6,
            ..DerivationLimits::default()
        },
    )?;
    assert_eq!(work.work_bytes, 4);
    assert_eq!(work.output, b"four");
    assert_eq!(
        step_status(&work, 0),
        Some(&StepStatus::Failed {
            error: StepFailure::WorkBudgetExceeded { limit: 6 }
        })
    );
    Ok(())
}
