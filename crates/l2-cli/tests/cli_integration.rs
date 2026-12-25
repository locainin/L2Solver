//! Consolidated default CLI integration tests

#[path = "../../../tests/fixtures/capture_paths.rs"]
mod capture_paths;
#[path = "../../../tests/fixtures/captures.rs"]
mod captures;
#[path = "../../../tests/fixtures/lldp_limit.rs"]
mod lldp_limit_fixture;

#[path = "support/cli.rs"]
mod cli_support;
#[path = "support/help.rs"]
mod help_support;
#[path = "support/pcap.rs"]
mod pcap_support;

#[path = "../src/baseline_model.rs"]
mod baseline_model;
#[path = "../src/bounded_json.rs"]
mod bounded_json;
#[path = "../src/forensic_report.rs"]
mod forensic_report;
#[path = "../src/html_report.rs"]
mod html_report;
#[path = "../src/inspect.rs"]
mod inspect;
#[path = "../src/output.rs"]
mod output;
#[path = "../src/presentation.rs"]
mod presentation;
#[path = "../src/relationships_report.rs"]
mod relationships_report;
#[path = "../src/render.rs"]
pub mod render;
#[path = "../src/replay_time.rs"]
mod replay_time;
#[path = "../src/report.rs"]
mod report;
#[path = "../src/source_collection.rs"]
pub mod source_collection;
#[path = "../src/stp_render.rs"]
mod stp_render;
#[path = "../src/survey_report.rs"]
mod survey_report;
#[path = "../src/survey_stats.rs"]
mod survey_stats;

#[cfg(not(target_os = "linux"))]
#[path = "../src/publish.rs"]
mod publish;

#[cfg(not(target_os = "linux"))]
#[test]
fn secure_publication_requires_linux() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let destination = dir.path().join("publish-unsupported-output");
    let error = match publish::create(&destination, |_| Ok(())) {
        Ok(()) => return Err(std::io::Error::other("non-Linux must fail closed").into()),
        Err(error) => error,
    };
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    Ok(())
}

#[path = "cli/mod.rs"]
mod cli;

#[path = "cli_integration/aggregate.rs"]
mod aggregate_tests;
#[path = "cli_integration/air_history.rs"]
mod air_history_tests;
#[path = "cli_integration/assessment.rs"]
mod assessment_tests;
#[path = "cli_integration/baseline_model.rs"]
mod baseline_model_tests;
#[path = "cli_integration/baseline.rs"]
mod baseline_tests;
#[path = "cli_integration/bounded_json.rs"]
mod bounded_json_tests;
#[path = "cli_integration/build_surface.rs"]
mod build_surface_tests;
#[path = "cli_integration/byte_compare.rs"]
mod byte_compare_tests;
#[path = "cli_integration/capture_compare.rs"]
mod capture_compare_tests;
#[path = "cli_integration/change_history.rs"]
mod change_history_tests;
#[path = "cli_integration/controls.rs"]
mod controls_tests;
#[cfg(all(feature = "daemon", target_os = "linux"))]
#[path = "cli_integration/daemon.rs"]
mod daemon_tests;
#[path = "cli_integration/dhcp_history.rs"]
mod dhcp_history_tests;
#[path = "cli_integration/diagnostics.rs"]
mod diagnostics_tests;
#[path = "cli_integration/evidence.rs"]
mod evidence_tests;
#[path = "cli_integration/feature_arguments.rs"]
mod feature_arguments_tests;
#[path = "cli_integration/field_compare.rs"]
mod field_compare_tests;
#[path = "cli_integration/history.rs"]
mod history_tests;
#[path = "cli_integration/html_report.rs"]
mod html_report_tests;
#[path = "cli_integration/input.rs"]
mod input_tests;
#[path = "cli_integration/inspect.rs"]
mod inspect_tests;
#[path = "cli_integration/json_payloads.rs"]
mod json_payloads_tests;
#[path = "cli_integration/json.rs"]
mod json_tests;
#[path = "cli_integration/link_type.rs"]
mod link_type_tests;
#[path = "cli_integration/linux_cooked.rs"]
mod linux_cooked_tests;
#[cfg(not(feature = "live"))]
#[path = "cli_integration/live_disabled.rs"]
mod live_disabled_tests;
#[path = "cli_integration/observe.rs"]
mod observe_tests;
#[path = "cli_integration/output_failures.rs"]
mod output_failures_tests;
#[path = "cli_integration/output.rs"]
mod output_tests;
#[path = "cli_integration/public_completions.rs"]
mod public_completions_tests;
#[path = "cli_integration/receive.rs"]
mod receive_tests;
#[path = "cli_integration/relationships.rs"]
mod relationships_tests;
#[path = "cli_integration/render.rs"]
mod render_tests;
#[path = "cli_integration/replay_time.rs"]
mod replay_time_tests;
#[cfg(all(feature = "daemon", target_os = "linux"))]
#[path = "cli_integration/report_shell.rs"]
mod report_shell_tests;
#[path = "cli_integration/report.rs"]
mod report_tests;
#[cfg(all(feature = "daemon", target_os = "linux"))]
#[path = "cli_integration/reports.rs"]
mod reports_tests;
#[path = "cli_integration/source_mapping.rs"]
mod source_mapping_tests;
#[path = "cli_integration/survey_report.rs"]
mod survey_report_tests;
#[path = "cli_integration/survey_stats.rs"]
mod survey_stats_tests;
#[path = "cli_integration/survey.rs"]
mod survey_tests;
#[path = "cli_integration/wifi.rs"]
mod wifi_tests;
