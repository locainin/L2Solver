//! Shared dispatch for local diagnostics and immutable report operations
use crate::{arguments::Operations, build_info, evidence, report_validate};
use std::{error::Error, io::Write};

pub fn run(options: &Operations, output: &mut impl Write) -> Result<(), Box<dyn Error>> {
    match options {
        Operations::History(args) => crate::history::run(&args.capture, args.window_ms, output),
        Operations::AirHistory(args) => {
            crate::air_history::run(&args.capture, args.window_ms, output)
        }
        Operations::Controls {
            file,
            previous,
            format,
        } => crate::controls::run(file, previous.as_deref(), *format, output),
        Operations::Version { features, json } => build_info::run(false, *features, *json, output),
        Operations::Doctor { json } => build_info::run(true, true, *json, output),
        Operations::ReportValidate { report } => report_validate::run(report, output),
        Operations::Evidence(args) => evidence::run(args, output),
        #[cfg(all(target_os = "linux", feature = "daemon"))]
        Operations::Reports(args) => crate::daemon::reports(args, output),
    }
}
