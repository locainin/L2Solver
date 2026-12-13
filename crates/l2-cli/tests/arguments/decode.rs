use super::common::{TestResult, opt, verify_budget_command};
use l2_cli::arguments::WorkbenchCommand;
use l2_workbench::derivation::{DEFAULT_MAX_WORK_BYTES, DerivationLimits, MAX_OUTPUT_BYTES};

#[test]
fn numeric_defaults_zero_rejection_and_help() -> TestResult {
    let l = DerivationLimits::default();
    verify_budget_command(
        &[
            "decode",
            "case.json",
            "--node",
            "1",
            "--recipe",
            "recipe.json",
        ],
        |cmd| {
            let WorkbenchCommand::Decode(o) = cmd else {
                return Err("decode command was not selected".into());
            };
            Ok(vec![
                (
                    opt("--max-recipe-bytes", 65536),
                    o.max_recipe_bytes.to_string(),
                ),
                (
                    opt("--max-input-bytes", l.max_input_bytes),
                    o.max_input_bytes.to_string(),
                ),
                (
                    opt("--max-output-bytes", l.max_output_bytes),
                    o.max_output_bytes.to_string(),
                ),
                (
                    opt("--max-intermediate-bytes", l.max_intermediate_bytes),
                    o.max_intermediate_bytes.to_string(),
                ),
                (
                    opt("--max-work-bytes", l.max_work_bytes),
                    o.max_work_bytes.to_string(),
                ),
                (opt("--max-steps", l.max_steps), o.max_steps.to_string()),
                (
                    opt("--max-constraints", l.max_constraints),
                    o.max_constraints.to_string(),
                ),
                (
                    opt("--max-recipe-parameter-bytes", l.max_recipe_parameter_bytes),
                    o.max_recipe_parameter_bytes.to_string(),
                ),
                (opt("--max-items", 64), o.max_items.to_string()),
                (
                    opt("--max-total-input-bytes", 16 * 1024 * 1024),
                    o.max_total_input_bytes.to_string(),
                ),
                (
                    opt("--max-total-work-bytes", DEFAULT_MAX_WORK_BYTES * 4),
                    o.max_total_work_bytes.to_string(),
                ),
                (
                    opt("--max-total-output-bytes", MAX_OUTPUT_BYTES * 16),
                    o.max_total_output_bytes.to_string(),
                ),
                (
                    opt("--max-total-report-bytes", 4 * 1024 * 1024),
                    o.max_total_report_bytes.to_string(),
                ),
            ])
        },
    )
}
