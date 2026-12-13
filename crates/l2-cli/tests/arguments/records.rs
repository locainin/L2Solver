use super::common::{TestResult, opt, verify_budget_command};
use l2_cli::arguments::WorkbenchCommand;
use l2_workbench::protocol::RecordLimits;

#[test]
fn numeric_defaults_zero_rejection_and_help() -> TestResult {
    let l = RecordLimits::default();
    verify_budget_command(
        &[
            "records",
            "case.json",
            "--node",
            "1",
            "--schema",
            "schema.json",
        ],
        |cmd| {
            let WorkbenchCommand::Records(o) = cmd else {
                return Err("records command was not selected".into());
            };
            Ok(vec![
                (
                    opt("--max-schema-bytes", 1_048_576),
                    o.max_schema_bytes.to_string(),
                ),
                (
                    opt("--max-input-bytes", l.max_input_bytes),
                    o.max_input_bytes.to_string(),
                ),
                (
                    opt("--max-records", l.max_records),
                    o.max_records.to_string(),
                ),
                (
                    opt("--max-identifier-bytes", l.max_identifier_bytes),
                    o.max_identifier_bytes.to_string(),
                ),
                (
                    opt("--max-report-bytes", l.max_report_bytes),
                    o.max_report_bytes.to_string(),
                ),
                (opt("--max-groups", l.max_groups), o.max_groups.to_string()),
                (
                    opt("--max-output-bytes", l.max_output_bytes),
                    o.max_output_bytes.to_string(),
                ),
                (
                    opt("--max-issue-examples", l.max_issue_examples),
                    o.max_issue_examples.to_string(),
                ),
            ])
        },
    )
}
