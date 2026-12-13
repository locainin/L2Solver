use super::common::{TestResult, help_defaults, opt, reject_zero, workbench};
use l2_cli::arguments::WorkbenchCommand;
use l2_workbench::reconstruction::Limits;

#[test]
fn numeric_defaults_zero_rejection_and_help() -> TestResult {
    let command = &["build", "capture.pcapng"];
    let l = Limits::default();
    let WorkbenchCommand::Build { resources, .. } = workbench(command)? else {
        return Err("build command was not selected".into());
    };
    assert_eq!(resources.limits(), l);
    let defaults = [
        opt("--max-frames", l.frames),
        opt("--max-bytes", l.bytes),
        opt("--max-units", l.units),
        opt("--max-sessions", l.sessions),
        opt("--max-datagrams", l.datagrams),
        opt("--max-range-bytes", l.range_bytes),
        opt("--max-range-observations", l.range_observations),
        opt("--max-range-retained-bytes", l.range_retained_bytes),
    ];
    reject_zero(command, &defaults);
    help_defaults(command, &defaults)
}
