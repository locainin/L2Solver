mod capture;
mod help;

#[cfg(feature = "workbench")]
use super::model::{CacheCommand, ExportOptions, RecoveryOptions, RefineOptions};
use super::{
    model::{
        Command, CompletionShell, OutputFormat, ReportOptions, SurveyInput, SurveyOptions,
        WifiOptions,
    },
    value,
};
use capture::CaptureCommand;
use clap::{Args, CommandFactory, Parser, Subcommand, error::ErrorKind};
#[cfg(feature = "workbench")]
use help::EXTRACT_HELP;
#[cfg(feature = "dev-tools")]
use help::dev_help;
use help::{ABOUT, root_help};
use l2_audit::AssessmentProfile;
use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
    time::Duration,
};

#[derive(Debug, Parser)]
#[command(
    name = "l2solver",
    version,
    about = ABOUT,
    defer = help::grouped,
    long_about = None,
    after_help = root_help(),
    arg_required_else_help = true
)]
#[cfg_attr(feature = "dev-tools", command(after_long_help = dev_help()))]
struct Cli {
    #[command(subcommand)]
    command: TopCommand,
}

// Share the assessment definitions with the full help and completion tree
#[derive(Debug, Parser)]
#[command(name = "l2solver")]
enum AssessmentCommand {
    /// Assess an offline capture or a bounded live interface
    #[command(
        long_about = "Assess an offline capture or a bounded live interface.\n\nPass CAPTURE to read a capture file, or use --interface to capture from a live interface. These input modes are mutually exclusive. Live capture requires exactly one limit: --duration (1s to 5m) or --packets (1 to 10000).\n\nProduction builds include live capture. Custom Cargo builds must enable it with `cargo build -p l2-cli --features live`.\n\nReports go to standard output by default. Use --format to choose text, JSON, or HTML. Use --output FILE to write the report to a file instead."
    )]
    Assess(AssessmentArgs),
    #[command(hide = true)]
    Survey(AssessmentArgs),
}

impl AssessmentCommand {
    fn finish(self) -> Result<Command, clap::Error> {
        match self {
            Self::Assess(arguments) | Self::Survey(arguments) => {
                arguments.finish().map(Command::Assess)
            }
        }
    }
}

#[derive(Debug, Subcommand)]
enum TopCommand {
    #[cfg(feature = "workbench")]
    #[command(flatten)]
    Investigation(super::InvestigationCommand),
    #[command(flatten)]
    Operations(super::Operations),
    /// Run a bounded active network operation
    #[cfg(any(feature = "workbench", feature = "live"))]
    Active(l2_active_cli::ActiveArgs),
    /// Combine two to sixteen labeled wired or Wi-Fi assessment reports
    Aggregate(super::AggregateOptions),
    #[cfg(all(target_os = "linux", feature = "daemon"))]
    /// Write one fixed saved assessment for an SSH forced command
    ReportStdio {
        #[arg(long, value_name = "PATH")]
        report: PathBuf,
    },
    #[cfg(feature = "playbook")]
    /// Run a TOML playbook of offline wired or Wi-Fi assessments
    Playbook {
        #[arg(value_name = "FILE")]
        path: PathBuf,
        /// Validate the plan and paths without producing reports
        #[arg(long)]
        check: bool,
    },
    #[cfg(all(target_os = "linux", feature = "daemon"))]
    /// Serve one saved JSON report over a private local Unix socket
    Daemon(super::DaemonOptions),
    #[cfg(feature = "workbench")]
    /// Recover artifacts from a PCAP/PCAPNG capture
    #[command(
        arg_required_else_help = true,
        alias = "export",
        display_order = 0,
        long_about = "Recover complete native HTTP bodies, FTP transfer candidates and files. For nested captures use investigate. Recursively validated archive members are published with their parent archives. TShark on PATH adds objects with safe generated names. TShark objects do not include packet provenance; native provenance is retained in the export reports.",
        after_help = EXTRACT_HELP
    )]
    Extract(ExportOptions),
    #[cfg(feature = "workbench")]
    /// Verify an extraction directory, its artifacts and published Case evidence offline
    #[command(
        after_help = "Checks internal consistency. Use --manifest-sha256 with an independently recorded digest to detect changes to the manifest itself. Exit 3 indicates a partial extraction or incomplete output hashes. Invalid packages exit 1."
    )]
    VerifyExtract(super::VerifyExtractOptions),
    #[cfg(feature = "workbench")]
    /// Refine an ordinary file or export directory without requiring a capture
    #[command(
        long_about = "Analyze an ordinary file or export directory, including .bin files, without requiring a PCAP or PCAPNG input. Use -- before a filename starting with -. Refinement writes artifacts, a manifest, and a summary into a result directory. Small inputs may be retained; larger inputs stay in place while bounded PNG and ZIP ranges may be published with partial coverage. By default the directory is INPUT.refined; use --output to select another directory. Use --dry-run to report planned work without writing a result. --salvage enables recovery of supported partial archive members; it does not repair arbitrary damaged files. Reuse verifies full SHA-256 digests of the source and output files against the recorded result. If untrusted users previously had write access to the result, create a fresh result at a trusted destination. --refresh recomputes and atomically replaces that owned result. Unrelated existing paths are refused. Refinement processes sources serially to enforce shared resource limits."
    )]
    Refine(RefineArgs),
    #[cfg(feature = "workbench")]
    /// Inspect or manage persistent recovery results
    Cache {
        #[command(subcommand)]
        command: CacheCommand,
    },
    /// Generate shell completion scripts
    Completions {
        #[arg(value_enum, value_name = "SHELL")]
        shell: CompletionShell,
    },
    /// Show MAC/IP, ARP, DNS, and transport relationships in one capture
    Relationships(CapturePath),
    #[command(flatten)]
    Assessment(AssessmentCommand),
    /// Create or compare a typed observation baseline
    Baseline {
        #[command(subcommand)]
        command: BaselineCommand,
    },
    /// Inspect, observe, dump, compare, or record capture data
    Capture {
        #[command(subcommand)]
        command: CaptureCommand,
    },
    #[cfg(feature = "workbench")]
    /// Reconstruct traffic, recover artifacts, and test explicit byte hypotheses
    #[command(defer = help::grouped)]
    Workbench {
        #[command(subcommand)]
        command: crate::arguments::WorkbenchCommand,
    },
    /// Assess raw IEEE 802.11 or radiotap evidence
    Wifi {
        #[command(subcommand)]
        command: WifiCommand,
    },
    /// List interfaces and their capture capabilities
    Interfaces,
    /// Validate assessment policy files
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    #[cfg(feature = "dev-tools")]
    #[command(hide = true)]
    Dev {
        #[command(subcommand)]
        command: super::dev::DevCommand,
    },
    // Older scripts can keep using these names without duplicating the public commands
    #[command(hide = true)]
    Inspect(CapturePath),
    #[command(hide = true)]
    Observe(CapturePath),
    #[command(hide = true)]
    Json(CapturePath),
    #[command(hide = true)]
    Listen(LegacyLiveArgs),
    #[command(hide = true, name = "wifi-listen")]
    WifiListen(LegacyLiveArgs),
    #[command(hide = true)]
    Record(LegacyRecordArgs),
}

#[derive(Debug, Args)]
struct CapturePath {
    /// Capture file to read
    #[arg(value_name = "CAPTURE")]
    capture: PathBuf,
}

#[cfg(feature = "workbench")]
#[derive(Debug, Args)]
struct RefineArgs {
    /// Input file or export directory to refine
    #[arg(value_name = "INPUT")]
    input: PathBuf,
    /// Write the refined result to this directory instead of INPUT.refined
    #[arg(short, long, value_name = "DIRECTORY")]
    output: Option<PathBuf>,
    /// Show planned work without writing a result
    #[arg(long)]
    dry_run: bool,
    /// Recover supported partial archive members
    #[arg(long)]
    salvage: bool,
    /// Set the aggregate source and manifest read limit for this invocation
    #[arg(long, value_name = "SIZE", default_value = format!("{}GiB", RecoveryOptions::SOURCE_GIB), value_parser = value::parse_byte_size)]
    source_read_limit: u64,
    #[command(flatten)]
    recovery: RecoveryOptions,
}

#[derive(Debug, Args)]
struct CaptureSource {
    /// Read this capture file or use --interface for live capture
    #[arg(value_name = "CAPTURE", conflicts_with = "interface")]
    capture: Option<PathBuf>,
    /// Capture from this live interface instead of reading CAPTURE
    #[arg(
        short = 'i',
        long,
        value_name = "INTERFACE",
        conflicts_with = "capture"
    )]
    interface: Option<String>,
    /// Stop live capture after 1s to 5m (requires --interface)
    #[arg(long, value_parser = value::duration, requires = "interface", conflicts_with = "packets")]
    duration: Option<Duration>,
    /// Stop live capture after 1 to 10000 packets (requires --interface)
    #[arg(long, value_parser = value::packets, requires = "interface", conflicts_with = "duration")]
    packets: Option<u32>,
}

#[derive(Debug, Args)]
#[command(after_help = super::model::STREAMING_HELP)]
struct AssessmentArgs {
    #[command(flatten)]
    source: CaptureSource,
    /// Write compact JSON without packet details or inventory (full JSON limit is 32 MiB)
    #[arg(long, conflicts_with_all = ["evidence", "verbosity"])]
    summary_only: bool,
    /// Read assessment policy from this JSON file
    #[arg(long, value_name = "POLICY")]
    policy: Option<PathBuf>,
    /// Bind a live interface to a stable operator source label
    #[arg(
        long = "source-label",
        value_name = "LABEL",
        value_parser = value::source_label,
        requires = "interface",
        conflicts_with_all = ["capture", "sources"]
    )]
    source_label: Option<String>,
    /// Map a capture-local interface to a stable operator source label
    #[arg(
        long = "source",
        value_name = "SECTION:INDEX=LABEL",
        value_parser = value::source_mapping
    )]
    sources: Vec<super::model::SourceMapping>,
    /// Choose the assessment coverage profile
    #[arg(long, default_value = "opportunistic", value_parser = value::profile)]
    profile: AssessmentProfile,
    #[command(flatten)]
    report: RawReportOptions,
}

#[derive(Clone, Debug, Args)]
struct RawReportOptions {
    /// Choose text, JSON, or HTML report output
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
    #[command(flatten)]
    report: ReportOptions,
}

#[derive(Debug, Subcommand)]
enum BaselineCommand {
    /// Create a baseline from observations without known analysis omissions
    Create {
        #[arg(value_name = "CAPTURE")]
        capture: PathBuf,
        #[arg(value_name = "OUTPUT")]
        output: PathBuf,
        /// Bind a capture-local interface to a stable operator label
        #[arg(long = "source", value_name = "SECTION:INDEX=LABEL", value_parser = value::source_mapping)]
        sources: Vec<super::model::SourceMapping>,
        /// Allow creating a baseline from retained observations in an incomplete capture
        #[arg(long)]
        allow_incomplete: bool,
    },
    /// Compare retained observations with a prior baseline
    Compare {
        #[arg(value_name = "BASELINE")]
        baseline: PathBuf,
        #[arg(value_name = "CAPTURE")]
        capture: PathBuf,
        #[arg(long)]
        fail_on_change: bool,
        /// Bind a capture-local interface to the same stable label used at creation
        #[arg(long = "source", value_name = "SECTION:INDEX=LABEL", value_parser = value::source_mapping)]
        sources: Vec<super::model::SourceMapping>,
    },
}

#[derive(Debug, Subcommand)]
enum WifiCommand {
    /// Assess an offline wireless capture or bounded monitor interface
    Assess(WifiAssessmentArgs),
}

#[derive(Debug, Args)]
struct WifiAssessmentArgs {
    #[command(flatten)]
    source: CaptureSource,
    #[arg(long, value_name = "POLICY")]
    policy: Option<PathBuf>,
    #[command(flatten)]
    report: RawReportOptions,
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Parse, bound, and validate a policy without running an assessment
    Validate {
        #[arg(value_name = "POLICY")]
        policy: PathBuf,
    },
}

#[derive(Debug, Args)]
struct LegacyLiveArgs {
    interface: String,
    #[arg(value_parser = legacy_limit)]
    limit: super::model::LiveLimit,
}

#[derive(Debug, Args)]
struct LegacyRecordArgs {
    interface: String,
    #[arg(value_parser = legacy_limit)]
    limit: super::model::LiveLimit,
    output: PathBuf,
}

fn legacy_limit(value: &str) -> Result<super::model::LiveLimit, String> {
    if value.ends_with('s') || value.ends_with('m') {
        value::duration(value).map(super::model::LiveLimit::Duration)
    } else {
        value::packets(value).map(super::model::LiveLimit::Packets)
    }
}

/// Parse command arguments supplied without the executable name
///
/// # Errors
/// Returns clap's structured usage error when the arguments do not match the
/// bounded command grammar
pub fn parse(arguments: &[OsString]) -> Result<Command, clap::Error> {
    let mut with_program = Vec::with_capacity(arguments.len().saturating_add(1));
    with_program.push(OsString::from("l2solver"));
    with_program.extend_from_slice(arguments);
    parse_from(with_program)
}

/// Parse a complete process argument vector including the executable name
///
/// # Errors
/// Returns clap's structured usage error when the arguments do not match the
/// bounded command grammar
pub fn parse_from<I, T>(arguments: I) -> Result<Command, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut arguments: Vec<OsString> = arguments.into_iter().map(Into::into).collect();
    // A direct assessment need not build unrelated command trees
    if arguments
        .get(1)
        .and_then(|arg| arg.to_str())
        .is_some_and(AssessmentCommand::has_subcommand)
    {
        return AssessmentCommand::try_parse_from(arguments)?.finish();
    }
    // Preserve export as an extract alias unless a digest is explicitly selected
    #[cfg(feature = "workbench")]
    if arguments.get(1).is_some_and(|v| v == "export")
        && arguments
            .iter()
            .skip(2)
            .take_while(|v| *v != "--")
            .any(|v| v == "--artifact" || v.to_string_lossy().starts_with("--artifact="))
        && let Some(command) = arguments.get_mut(1)
    {
        *command = "export-artifact".into();
    }
    normalize_legacy_wifi(&mut arguments);
    Cli::try_parse_from(arguments)?.command.finish()
}

fn normalize_legacy_wifi(arguments: &mut Vec<OsString>) {
    let Some(command) = arguments.get(1) else {
        return;
    };
    let Some(operand) = arguments.get(2) else {
        return;
    };
    let control_word = ["assess", "help", "-h", "--help"]
        .iter()
        .any(|value| operand == OsStr::new(value));
    if command == OsStr::new("wifi") && !control_word {
        arguments.insert(2, OsString::from("assess"));
    }
}

#[must_use]
pub fn command() -> clap::Command {
    Cli::command()
}

impl TopCommand {
    fn finish(self) -> Result<Command, clap::Error> {
        match self {
            #[cfg(any(feature = "workbench", feature = "live"))]
            Self::Active(arguments) => Ok(Command::Active(arguments)),
            Self::Operations(options) => Ok(Command::Operations(options)),
            Self::Aggregate(options) => Ok(Command::Aggregate(options)),
            #[cfg(all(target_os = "linux", feature = "daemon"))]
            Self::ReportStdio { report } => Ok(Command::ReportStdio { report }),
            #[cfg(feature = "playbook")]
            Self::Playbook { path, check } => Ok(Command::Playbook { path, check }),
            #[cfg(all(target_os = "linux", feature = "daemon"))]
            Self::Daemon(options) => Ok(Command::Daemon(options)),
            #[cfg(feature = "workbench")]
            Self::Investigation(command) => Ok(Command::Investigation(command)),
            #[cfg(feature = "workbench")]
            Self::Extract(options) => Ok(Command::Export(options)),
            #[cfg(feature = "workbench")]
            Self::VerifyExtract(options) => Ok(Command::VerifyExtract(options)),
            #[cfg(feature = "workbench")]
            Self::Refine(arguments) => {
                let mut recovery = arguments.recovery;
                // Keep explicit single-worker invocations compatible with the serial source loop
                if recovery.jobs.is_some_and(|jobs| jobs > 1) {
                    return Err(Cli::command().error(
                        ErrorKind::ValueValidation,
                        "refine processes sources serially. Omit --jobs or use --jobs 1",
                    ));
                }
                recovery.source_read_limit = arguments.source_read_limit;
                Ok(Command::Refine(RefineOptions {
                    input: arguments.input,
                    output: arguments.output,
                    dry_run: arguments.dry_run,
                    salvage: arguments.salvage,
                    recovery,
                }))
            }
            #[cfg(feature = "workbench")]
            Self::Cache { command } => Ok(Command::Cache(command)),
            Self::Completions { shell } => Ok(Command::Completions(shell)),
            Self::Assessment(command) => command.finish(),
            Self::Baseline { command } => Ok(command.finish()),
            Self::Capture { command } => command.finish(),
            #[cfg(feature = "workbench")]
            Self::Workbench { command } => Ok(Command::Workbench(command)),
            Self::Wifi { command } => command.finish(),
            Self::Interfaces => Ok(Command::Interfaces),
            Self::Policy { command } => Ok(command.finish()),
            #[cfg(feature = "dev-tools")]
            Self::Dev { command } => Ok(Command::Dev(command)),
            Self::Inspect(path) => Ok(Command::Inspect(path.capture)),
            Self::Relationships(path) => Ok(Command::Relationships(path.capture)),
            Self::Observe(path) => Ok(Command::Observe(path.capture)),
            Self::Json(path) => Ok(Command::Json(path.capture)),
            Self::Listen(arguments) => Ok(Command::Listen {
                interface: arguments.interface,
                limit: arguments.limit,
            }),
            Self::WifiListen(arguments) => Ok(Command::Wifi(WifiOptions {
                input: SurveyInput::Live {
                    interface: arguments.interface,
                    limit: arguments.limit,
                },
                policy: None,
                format: super::model::OutputFormat::Text,
                report: ReportOptions::default(),
            })),
            Self::Record(arguments) => Ok(Command::Record {
                interface: arguments.interface,
                limit: arguments.limit,
                output: arguments.output,
            }),
        }
    }
}

impl AssessmentArgs {
    fn finish(self) -> Result<SurveyOptions, clap::Error> {
        let input = self.source.finish()?;
        if self.summary_only && self.report.format != OutputFormat::Json {
            return Err(usage_error("--summary-only requires --format json"));
        }
        Ok(SurveyOptions {
            input,
            summary_only: self.summary_only,
            policy: self.policy,
            sources: self.sources,
            source_label: self.source_label,
            format: self.report.format,
            profile: self.profile,
            report: self.report.report,
        })
    }
}

impl WifiAssessmentArgs {
    fn finish(self) -> Result<WifiOptions, clap::Error> {
        let input = self.source.finish()?;
        Ok(WifiOptions {
            input,
            policy: self.policy,
            format: self.report.format,
            report: self.report.report,
        })
    }
}

impl CaptureSource {
    fn finish(self) -> Result<SurveyInput, clap::Error> {
        let Self {
            capture,
            interface,
            duration,
            packets,
        } = self;
        // A file source cannot consume limits intended for a live interface
        if capture.is_some() && (duration.is_some() || packets.is_some()) {
            return Err(usage_error("live limits require --interface"));
        }
        match (capture, interface) {
            (Some(capture), None) => Ok(SurveyInput::File(capture)),
            (None, Some(interface)) => value::limit(duration, packets)
                .map(|limit| SurveyInput::Live { interface, limit })
                .map_err(usage_error),
            (None, None) => Err(usage_error("CAPTURE or --interface is required")),
            (Some(_), Some(_)) => Err(usage_error(
                "CAPTURE and --interface are mutually exclusive",
            )),
        }
    }
}

impl BaselineCommand {
    fn finish(self) -> Command {
        match self {
            Self::Create {
                capture,
                output,
                sources,
                allow_incomplete,
            } => Command::BaselineCreate {
                capture,
                output,
                sources,
                allow_incomplete,
            },
            Self::Compare {
                baseline,
                capture,
                fail_on_change,
                sources,
            } => Command::BaselineCompare {
                baseline,
                capture,
                fail_on_change,
                sources,
            },
        }
    }
}

impl WifiCommand {
    fn finish(self) -> Result<Command, clap::Error> {
        match self {
            Self::Assess(arguments) => arguments.finish().map(Command::Wifi),
        }
    }
}

impl PolicyCommand {
    fn finish(self) -> Command {
        match self {
            Self::Validate { policy } => Command::PolicyValidate { policy },
        }
    }
}

fn usage_error(message: &'static str) -> clap::Error {
    Cli::command().error(ErrorKind::MissingRequiredArgument, message)
}

#[cfg(all(test, feature = "workbench"))]
mod tests {
    use super::*;

    #[test]
    fn workbench_positionals_reject_typo_flags_and_accept_stdin_dash() {
        let err = parse_from(["l2solver", "workbench", "inspect", "--formatt"]);
        assert!(err.is_err());
        assert_eq!(
            err.err().map(|e| e.kind()),
            Some(ErrorKind::UnknownArgument)
        );

        let err = parse_from([
            "l2solver",
            "workbench",
            "decode",
            "--bogus",
            "--node",
            "1",
            "--recipe",
            "r.json",
        ]);
        assert!(err.is_err());
        assert_eq!(
            err.err().map(|e| e.kind()),
            Some(ErrorKind::UnknownArgument)
        );

        let stdin_case = parse_from(["l2solver", "workbench", "inspect", "-"]);
        assert!(stdin_case.is_ok());
    }
}
