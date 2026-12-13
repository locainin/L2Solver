use super::common::{TestResult, opt, verify_budget_command};
use l2_cli::arguments::WorkbenchCommand;
use l2_workbench::evidence::MAX_BLOB_TOTAL_BYTES;

#[test]
fn numeric_defaults_zero_rejection_and_help() -> TestResult {
    verify_budget_command(&["concatenate", "case.json", "--node", "1"], |cmd| {
        let WorkbenchCommand::Concatenate(o) = cmd else {
            return Err("concatenate command was not selected".into());
        };
        Ok(vec![(
            opt("--max-output-bytes", MAX_BLOB_TOTAL_BYTES),
            o.max_output_bytes.to_string(),
        )])
    })
}
