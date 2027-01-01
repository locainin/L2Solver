//! Process boundary for bounded capture assessment and developer diagnostics

#![forbid(unsafe_code)]

#[cfg(any(feature = "workbench", feature = "live"))]
mod active;
mod aggregate;
mod air_history;
#[cfg(all(feature = "workbench", target_os = "linux"))]
mod allocator;
mod baseline;
mod baseline_model;
mod bounded_json;
mod build_info;
#[cfg(feature = "workbench")]
mod cache_cli;
mod capture_compare;
#[cfg(any(test, feature = "dev-fixtures"))]
#[path = "../../../tests/fixtures/captures.rs"]
pub mod capture_fixtures;
#[cfg(feature = "workbench")]
mod capture_tcp;
#[cfg(feature = "workbench")]
mod case_snapshot;
mod completion;
mod controls;
#[cfg(all(target_os = "linux", feature = "daemon"))]
mod daemon;
#[cfg(feature = "dev-tools")]
mod dev;
mod evidence;
#[cfg(feature = "workbench")]
mod export;
mod field_compare;
mod forensic_report;
mod history;
mod html_report;
mod input;
mod inspect;
mod interfaces;
#[cfg(feature = "workbench")]
mod investigation;
mod io_writers;
mod json;
#[cfg(feature = "workbench")]
mod memory_error;
mod observe;
mod outcome;
mod output;
#[cfg(feature = "live")]
mod passive_session;
#[cfg(feature = "playbook")]
mod playbook;
mod presentation;
#[cfg(feature = "workbench")]
mod publication_transition;
mod publish;
mod record;
#[cfg(feature = "workbench")]
mod recovery_job;
#[cfg(feature = "workbench")]
mod recovery_ledger;
#[cfg(feature = "workbench")]
mod refine;
mod relationships;
mod relationships_report;
mod render;
mod replay_time;
mod report;
#[cfg(feature = "workbench")]
mod result_directory;
#[cfg(feature = "workbench")]
mod retained_memory;
mod safe_filename;
mod source_collection;
mod stp_render;
mod survey;
mod survey_report;
#[cfg(feature = "live")]
mod survey_stats;
#[cfg(feature = "workbench")]
mod tar;
mod wifi;
mod wifi_report;
#[cfg(feature = "workbench")]
mod workbench;

use l2_cli::arguments::{self, Command};
use outcome::RunOutcome;
use std::{
    env,
    error::Error,
    io::{self, IsTerminal, Write},
    path::Path,
    process::ExitCode,
};

fn run(command: &Command) -> Result<RunOutcome, Box<dyn Error>> {
    if let Some(path) = report_output(command) {
        // Rendering streams to a private inode; only a successful complete render is published
        return Ok(publish::create(path, |file| {
            let mut buffer = io::BufWriter::new(file);
            let outcome = execute(command, &mut buffer, output::Destination::Staged)
                .map_err(|error| io::Error::other(error.to_string()))?;
            buffer.flush()?;
            Ok(outcome)
        })?);
    }

    // Standard output permits an early consumer to close the pipe successfully
    let sink = output::BrokenPipeWriter::new(io::stdout().lock());
    let mut stdout = io::BufWriter::new(sink);
    // Closed output becomes a sink while the command finishes its semantic result
    let outcome = execute(command, &mut stdout, output::Destination::Stdout)?;
    stdout.flush().map_err(|error| -> Box<dyn Error> {
        match command {
            #[cfg(any(feature = "workbench", feature = "live"))]
            Command::Active(_) => Box::new(l2_active_cli::Error::Output(error)),
            _ => Box::new(error),
        }
    })?;
    Ok(outcome)
}

fn execute_operation(
    options: &arguments::Operations,
    output: &mut impl Write,
) -> Result<RunOutcome, Box<dyn Error>> {
    use arguments::Operations;
    match options {
        Operations::History(args) => {
            return history::run(&args.capture, args.window_ms, args.strict_windows, output)
                .map(completion_outcome);
        }
        Operations::AirHistory(args) => {
            return air_history::run(&args.capture, args.window_ms, args.strict_windows, output)
                .map(completion_outcome);
        }
        Operations::Controls {
            file,
            previous,
            format,
        } => controls::run(file, previous.as_deref(), *format, output),
        Operations::Version { features, json } => build_info::run(false, *features, *json, output),
        Operations::Doctor { json } => build_info::run(true, true, *json, output),
        Operations::ReportValidate { report } => aggregate::validate(report, output),
        Operations::Evidence(args) => evidence::run(args, output),
        #[cfg(all(target_os = "linux", feature = "daemon"))]
        Operations::Reports(args) => daemon::reports(args, output),
    }?;
    Ok(RunOutcome::Completed)
}

fn execute(
    command: &Command,
    output: &mut impl Write,
    destination: output::Destination,
) -> Result<RunOutcome, Box<dyn Error>> {
    // One dispatcher keeps exit semantics identical across compatibility aliases
    match command {
        #[cfg(any(feature = "workbench", feature = "live"))]
        Command::Active(options) => active::run(options, output),
        Command::Operations(options) => execute_operation(options, output),
        Command::Aggregate(options) => aggregate::execute(options, output).map(completion_outcome),
        #[cfg(all(target_os = "linux", feature = "daemon"))]
        Command::ReportStdio { report } => {
            daemon::write_snapshot(report, output).map(|()| RunOutcome::Completed)
        }
        #[cfg(feature = "playbook")]
        Command::Playbook { path, check } => playbook::run(path, *check, output),
        #[cfg(all(target_os = "linux", feature = "daemon"))]
        Command::Daemon(options) => daemon::run(options).map(|()| RunOutcome::Completed),
        #[cfg(feature = "workbench")]
        Command::Investigation(args) => investigation::manage(args, output),
        #[cfg(feature = "workbench")]
        Command::Export(options) => extract_capture(options, output),
        #[cfg(feature = "workbench")]
        Command::VerifyExtract(options) => {
            result_directory::verify_extract(options, output).map(completion_outcome)
        }
        #[cfg(feature = "workbench")]
        Command::Refine(options) => refine_file(options, output),
        #[cfg(feature = "workbench")]
        Command::Cache(command) => cache_cli::run(command, output).map(|()| RunOutcome::Completed),
        Command::Completions(shell) => {
            arguments::generate_completions(*shell, output)?;
            Ok(RunOutcome::Completed)
        }
        Command::Inspect(path) => inspect_capture(path, output),
        Command::Relationships(path) => Ok(completion_outcome(relationships::run(path, output)?)),
        Command::Json(path) => {
            let mut link = l2_io::ReplayLink::new(input::capture(path)?)
                .map_err(|error| input::capture_error(path, error))?;
            Ok(completion_outcome(json::write(&mut link, output).map_err(
                |error| input::boxed_capture_error(path, error),
            )?))
        }
        Command::Observe(path) => observe_capture(path, output),
        Command::Wifi(options) => {
            Ok(wifi::run(options, output)?.process_outcome(options.report.fail_on_findings))
        }
        Command::Interfaces => {
            interfaces::run(output, &mut io::stderr().lock()).map(completion_outcome)
        }
        Command::Listen { interface, limit } => {
            Ok(completion_outcome(listen(interface, *limit, output)?))
        }
        Command::Record {
            interface,
            limit,
            output: path,
        } => record::run(interface, *limit, path, output).map(completion_outcome),
        Command::CaptureFields(options) => {
            field_compare::run(options, output).map(|()| RunOutcome::Completed)
        }
        Command::CaptureCompare(options) => {
            capture_compare::run(options, output).map(|()| RunOutcome::Completed)
        }
        #[cfg(feature = "workbench")]
        Command::CaptureTcp(options) => Ok(completion_outcome(capture_tcp::run(options, output)?)),
        #[cfg(feature = "workbench")]
        Command::Workbench(command) => workbench_outcome(workbench::run(command, output)),
        Command::Assess(options) => assess(options, output, destination),
        Command::BaselineCreate {
            capture,
            output: path,
            sources,
            allow_incomplete,
        } => create_baseline(capture, path, sources, *allow_incomplete, output),
        Command::BaselineCompare {
            baseline: path,
            capture,
            fail_on_change,
            sources,
        } => compare_baseline(path, capture, sources, *fail_on_change, output),
        Command::PolicyValidate { policy } => validate_policy(policy, output),
        #[cfg(feature = "dev-tools")]
        Command::Dev(command) => dev::run(command, output).map(|()| RunOutcome::Completed),
    }
}

fn create_baseline(
    capture: &std::path::Path,
    path: &std::path::Path,
    sources: &[arguments::SourceMapping],
    allow_incomplete: bool,
    output: &mut impl Write,
) -> Result<RunOutcome, Box<dyn Error>> {
    baseline::create(capture, path, sources, allow_incomplete, output).map(completion_outcome)
}

#[cfg(feature = "workbench")]
fn extract_capture(
    options: &arguments::ExportOptions,
    output: &mut impl Write,
) -> Result<RunOutcome, Box<dyn Error>> {
    // Resolve a saved plan before creating the job's memory budget
    let mut resolved = options.clone();
    let workspace = export::Workspace::prepare(&mut resolved)?;
    // Leave the frozen analysis settings intact for keys, policy and resume
    let mut execution = resolved.recovery.clone();
    execution.memory_limit = resolved.working_memory();
    let outcome = recovery_job::run(&execution, "capture extraction", |job| {
        export::run_with_job(&resolved, output, job, workspace.as_ref())
    })?;
    if outcome == RunOutcome::Interrupted {
        let _ = recovery_job::write_interruption(
            &mut io::stderr().lock(),
            &execution,
            resolved.capture != Path::new("-"),
            workspace.as_ref(),
        );
    }
    Ok(outcome)
}

#[cfg(feature = "workbench")]
fn refine_file(
    options: &arguments::RefineOptions,
    output: &mut impl Write,
) -> Result<RunOutcome, Box<dyn Error>> {
    let outcome = recovery_job::run(&options.recovery, "file refinement", |job| {
        refine::run_with_job(options, output, job)
    })?;
    if outcome == RunOutcome::Interrupted {
        let _ = recovery_job::write_interruption(
            &mut io::stderr().lock(),
            &options.recovery,
            !options.dry_run,
            None,
        );
    }
    Ok(outcome)
}

fn validate_policy(path: &Path, output: &mut impl Write) -> Result<RunOutcome, Box<dyn Error>> {
    let policy: l2_audit::Policy = bounded_json::read(input::regular(path)?, 65_536)?;
    policy.validate()?;
    writeln!(output, "Policy is valid")?;
    Ok(RunOutcome::Completed)
}

fn assess(
    options: &arguments::SurveyOptions,
    output: &mut impl Write,
    destination: output::Destination,
) -> Result<RunOutcome, Box<dyn Error>> {
    // Compute the semantic result before presentation can encounter a closed pipe
    let outcome = survey::assess(options, output, destination)?;
    Ok(outcome.process_outcome(options.report.fail_on_findings))
}

fn inspect_capture(path: &Path, output: &mut impl Write) -> Result<RunOutcome, Box<dyn Error>> {
    capture_path_header(output, path)?;
    let mut link = l2_io::ReplayLink::new(input::capture(path)?)
        .map_err(|error| input::capture_error(path, error))?;
    let summary = inspect::inspect(&mut link, output)
        .map_err(|error| input::boxed_capture_error(path, error))?;
    let complete =
        completion::complete(
            summary.malformed,
            summary.invalid,
            summary.unsupported,
            summary.truncated,
            [0, 0],
        ) && !l2_audit::capture_collection::reports_incomplete_collection(summary.collection);
    writeln!(
        output,
        "Capture inspection: {}",
        if complete { "complete" } else { "incomplete" }
    )?;
    Ok(completion_outcome(complete))
}

fn observe_capture(path: &Path, output: &mut impl Write) -> Result<RunOutcome, Box<dyn Error>> {
    capture_path_header(output, path)?;
    let mut link = l2_io::ReplayLink::new(input::capture(path)?)
        .map_err(|error| input::capture_error(path, error))?;
    let complete = observe::observe(&mut link, output)
        .map_err(|error| input::boxed_capture_error(path, error))?;
    writeln!(
        output,
        "STP observation: {}",
        if complete { "complete" } else { "incomplete" }
    )?;
    Ok(completion_outcome(complete))
}

fn compare_baseline(
    path: &Path,
    capture: &Path,
    sources: &[arguments::SourceMapping],
    fail_on_change: bool,
    output: &mut impl Write,
) -> Result<RunOutcome, Box<dyn Error>> {
    let comparison = baseline::compare(path, capture, sources)?;
    // Incomplete evidence takes precedence over a change-sensitive exit
    let outcome = if comparison.status == baseline::BaselineCollectionStatus::Incomplete {
        RunOutcome::Incomplete
    } else if fail_on_change && !comparison.changes.is_empty() {
        RunOutcome::Findings
    } else {
        RunOutcome::Completed
    };
    baseline::render_comparison(&comparison, output)?;
    Ok(outcome)
}

#[cfg(feature = "workbench")]
fn workbench_outcome(result: Result<bool, Box<dyn Error>>) -> Result<RunOutcome, Box<dyn Error>> {
    match result {
        Err(error) if recovery_job::is_cancellation(error.as_ref()) => {
            // Durable jobs print their own resume command only after committing a plan
            let _ = writeln!(io::stderr().lock(), "Interrupted (exit status 130).");
            Ok(RunOutcome::Interrupted)
        }
        other => other.map(completion_outcome),
    }
}

const fn completion_outcome(complete: bool) -> RunOutcome {
    if complete {
        RunOutcome::Completed
    } else {
        RunOutcome::Incomplete
    }
}

fn capture_path_header(output: &mut impl Write, path: &Path) -> io::Result<()> {
    writeln!(
        output,
        "Capture: {}",
        path.display().to_string().escape_debug()
    )
}

fn report_output(command: &Command) -> Option<&Path> {
    match command {
        Command::CaptureFields(options) => options.output.as_deref(),
        Command::Aggregate(options) => options.output.as_deref(),
        Command::Assess(options) => options.report.output.as_deref(),
        Command::Wifi(options) => options.report.output.as_deref(),
        #[cfg(feature = "workbench")]
        Command::Workbench(command) => command.output(),
        _ => None,
    }
}

#[cfg(feature = "live")]
fn listen(
    interface: &str,
    limit: arguments::LiveLimit,
    output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    let packets = limit.packet_ceiling();
    let duration = limit.duration_ceiling();
    // Live inspection remains receive-only and bounded by both ceilings
    let mut link = crate::passive_session::open(interface, packets, duration)?;
    writeln!(
        io::stderr().lock(),
        "Listening on {} (inbound filter requested, non-promiscuous, receive-only; at most {packets} frames / {} seconds)",
        interface.escape_debug(),
        duration.as_secs()
    )?;
    let summary = inspect::inspect(&mut link, output)?;
    let stats = link.statistics()?;
    let reason = link.stop_reason();
    let quality =
        completion::LiveCaptureQuality::from_statistics(reason, limit.duration_is_goal(), stats);
    let stop = match reason {
        Some(l2_live::StopReason::PacketLimit) => "packet-limit",
        Some(l2_live::StopReason::Deadline) => "deadline",
        None => "unavailable",
    };
    writeln!(
        output,
        "stop={stop} capture_received={} capture_dropped={} interface_dropped={} loss_counters_authoritative={}",
        stats.received(),
        stats.capture_dropped(),
        stats.interface_dropped(),
        stats.loss_counters_authoritative()
    )?;
    Ok(completion::complete_live(
        summary.malformed,
        summary.invalid,
        summary.unsupported,
        summary.truncated,
        &quality,
    ))
}

#[cfg(not(feature = "live"))]
fn listen(
    _interface: &str,
    _limit: arguments::LiveLimit,
    _output: &mut impl Write,
) -> Result<bool, Box<dyn Error>> {
    Err("live capture is optional; build with cargo build -p l2-cli --features live".into())
}

fn print_parse_error(error: &clap::Error) -> ExitCode {
    use clap::error::ErrorKind;

    // Missing top-level input prints help as a successful discovery action
    if error.kind() == ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand {
        // Diagnostic output cannot replace the command's semantic exit status
        let _ = write!(io::stdout().lock(), "{error}");
        return ExitCode::SUCCESS;
    }
    if error.kind() == ErrorKind::DisplayVersion {
        // Share the executable identity with the version command without
        // hashing the binary during normal argument parsing
        let _ = build_info::run(false, false, false, &mut io::stdout().lock());
        return ExitCode::SUCCESS;
    }
    // A closed diagnostic stream does not turn a usage error into success
    let _ = error.print();
    if error.kind() == ErrorKind::DisplayHelp {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn main() -> ExitCode {
    // Argument parsing completes before any capture or filesystem operation starts
    let mut command = match arguments::parse_from(env::args_os()) {
        Ok(command) => command,
        Err(error) => return print_parse_error(&error),
    };
    resolve_color(&mut command);
    match run(&command) {
        Ok(outcome) => {
            // Publication and stdout flushing must finish before claiming an export succeeded
            #[cfg(feature = "workbench")]
            print_export_notice(&command, outcome);
            print_output_notice(&command, outcome);
            outcome.exit_code()
        }
        Err(error) => {
            #[cfg(feature = "live")]
            if passive_session::interrupted() {
                let _ = writeln!(io::stderr().lock(), "capture interrupted");
                return RunOutcome::Interrupted.exit_code();
            }
            #[cfg(any(feature = "workbench", feature = "live"))]
            // Preserve the active command's structured diagnostic when selected
            if let Command::Active(options) = &command
                && let Some(active_error) = error.downcast_ref::<l2_active_cli::Error>()
            {
                let _ = l2_active_cli::write_error(
                    active_error,
                    options.format,
                    &mut io::stderr().lock(),
                );
                return ExitCode::FAILURE;
            }
            // Preserve failure even when stderr itself is unavailable
            #[cfg(feature = "workbench")]
            if structured_progress(&command) {
                let _ = writeln!(
                    io::stderr().lock(),
                    "{}",
                    serde_json::json!({
                        "type": "error", "message": error.to_string()
                    })
                );
                return ExitCode::FAILURE;
            }
            let _ = writeln!(
                io::stderr().lock(),
                "error: {}",
                error.to_string().escape_debug()
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "workbench")]
fn structured_progress(command: &Command) -> bool {
    match command {
        Command::Export(options) => options.recovery.progress == arguments::ProgressMode::Json,
        Command::VerifyExtract(options) => options.json,
        Command::Refine(options) => options.recovery.progress == arguments::ProgressMode::Json,
        _ => false,
    }
}

fn print_output_notice(command: &Command, outcome: RunOutcome) {
    #[cfg(feature = "workbench")]
    if matches!(
        command,
        Command::Workbench(
            arguments::WorkbenchCommand::Tshark(_)
                | arguments::WorkbenchCommand::ExtractNode { .. }
        )
    ) {
        return;
    }
    let Some(path) = report_output(command) else {
        return;
    };
    let incomplete = if outcome == RunOutcome::Incomplete {
        " (result incomplete; exit status 3)"
    } else {
        ""
    };
    let _ = writeln!(
        io::stderr().lock(),
        "Output written to {}{incomplete}",
        path.display().to_string().escape_debug()
    );
}

#[cfg(feature = "workbench")]
fn print_export_notice(command: &Command, outcome: RunOutcome) {
    let Command::Workbench(arguments::WorkbenchCommand::ExtractNode { node, output, .. }) = command
    else {
        return;
    };
    let destination = match output {
        Some(path) => path.display().to_string(),
        None if outcome == RunOutcome::Incomplete => "stdout".to_owned(),
        // A complete binary stdout export stays quiet for callers that consume its bytes
        None => return,
    };
    let incomplete = if outcome == RunOutcome::Incomplete {
        "; case collection is incomplete (exit status 3)"
    } else {
        ""
    };
    // Diagnostics stay off binary stdout and cannot replace the semantic exit status
    let _ = writeln!(
        io::stderr().lock(),
        "Exported retained bytes from node {node} to {}{incomplete}",
        destination.escape_debug()
    );
}

fn resolve_color(command: &mut Command) {
    let report = match command {
        Command::Assess(options) => &mut options.report,
        Command::Wifi(options) => &mut options.report,
        _ => return,
    };

    // NO_COLOR takes precedence over an explicit command-line setting
    if env::var_os("NO_COLOR").is_some() {
        report.color = arguments::ColorChoice::Never;
        return;
    }
    // Automatic color is limited to an interactive terminal destination
    if report.color == arguments::ColorChoice::Auto {
        report.color = if report.output.is_none() && io::stdout().is_terminal() {
            arguments::ColorChoice::Always
        } else {
            arguments::ColorChoice::Never
        };
    }
}
