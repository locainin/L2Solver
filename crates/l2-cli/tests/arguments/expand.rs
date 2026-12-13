use super::common::{TestResult, opt, verify_budget_command};
use l2_cli::arguments::WorkbenchCommand;
use l2_workbench::{
    artifact::zip::{MAX_ZIP_ENTRIES, MAX_ZIP_ENTRY_EXPANDED_BYTES, MAX_ZIP_TOTAL_EXPANDED_BYTES},
    evidence::{MAX_BLOB_TOTAL_BYTES, MAX_NODES},
};

#[test]
fn numeric_defaults_zero_rejection_and_help() -> TestResult {
    verify_budget_command(&["expand", "case.json", "--node", "1"], |cmd| {
        let WorkbenchCommand::Expand(o) = cmd else {
            return Err("expand command was not selected".into());
        };
        Ok(vec![
            (opt("--max-objects", MAX_NODES), o.max_objects.to_string()),
            (
                opt("--max-input-bytes", MAX_BLOB_TOTAL_BYTES),
                o.max_input_bytes.to_string(),
            ),
            (
                opt("--max-archive-entries", MAX_ZIP_ENTRIES),
                o.max_archive_entries.to_string(),
            ),
            (
                opt("--max-member-bytes", MAX_ZIP_ENTRY_EXPANDED_BYTES),
                o.max_member_bytes.to_string(),
            ),
            (
                opt("--max-zip-work-bytes", MAX_ZIP_TOTAL_EXPANDED_BYTES),
                o.max_zip_work_bytes.to_string(),
            ),
            (
                opt("--max-retained-bytes", MAX_BLOB_TOTAL_BYTES),
                o.max_retained_bytes.to_string(),
            ),
        ])
    })
}
