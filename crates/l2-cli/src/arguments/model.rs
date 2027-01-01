#[cfg(feature = "workbench")]
use super::WorkbenchCommand;
#[cfg(feature = "workbench")]
use clap::Subcommand;
use clap::{ArgAction, Args, ValueEnum};
use l2_audit::{AssessmentProfile, SourceLabelMap, SourceLabelMapError};
use l2_capture::InterfaceId;
#[cfg(feature = "workbench")]
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, time::Duration};

pub use l2_audit::MAX_SOURCE_LABEL_BYTES;

pub(super) const STREAMING_HELP: &str = "Saved captures support up to 4,294,967,295 records and 2^63 - 1 input bytes. Each frame is limited to 65,535 bytes and each PCAPNG block to 1 MiB. The complete input is validated.";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
    Html,
}

// Presentation choices never alter assessment or evidence state
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

/// The operator-selected condition that completes a bounded live receive run
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveLimit {
    Packets(u32),
    Duration(Duration),
}

#[cfg(feature = "live")]
impl LiveLimit {
    const DEFAULT_PACKETS: u32 = 10_000;
    const DEFAULT_DURATION: Duration = Duration::from_secs(30);

    #[must_use]
    pub const fn packet_ceiling(self) -> u32 {
        match self {
            Self::Packets(packets) => packets,
            Self::Duration(_) => Self::DEFAULT_PACKETS,
        }
    }

    #[must_use]
    pub const fn duration_ceiling(self) -> Duration {
        match self {
            Self::Packets(_) => Self::DEFAULT_DURATION,
            Self::Duration(duration) => duration,
        }
    }

    #[must_use]
    pub const fn duration_is_goal(self) -> bool {
        matches!(self, Self::Duration(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SurveyInput {
    File(PathBuf),
    Live { interface: String, limit: LiveLimit },
}

// Report controls remain shared by wired and wireless assessment
#[derive(Clone, Debug, Default, PartialEq, Eq, Args)]
pub struct ReportOptions {
    /// Write the report to FILE instead of standard output
    #[arg(long, value_name = "FILE")]
    pub output: Option<PathBuf>,
    /// Set text report color: auto, always, or never
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,
    /// Increase report detail; repeat for more detail
    #[arg(short = 'v', action = ArgAction::Count)]
    pub verbosity: u8,
    /// Include packet references and the evidence index in text reports
    #[arg(long)]
    pub evidence: bool,
    /// Exit with status 4 when the assessment has confirmed findings
    #[arg(long, alias = "ci")]
    pub fail_on_findings: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurveyOptions {
    pub input: SurveyInput,
    pub summary_only: bool,
    pub policy: Option<PathBuf>,
    pub sources: Vec<SourceMapping>,
    pub source_label: Option<String>,
    pub format: OutputFormat,
    pub profile: AssessmentProfile,
    pub report: ReportOptions,
}

/// Presentation identity for one assessment input
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplaySource {
    pub label: String,
    pub interface: Option<String>,
}

impl SurveyOptions {
    /// Return the operator label separately from the kernel interface name
    #[must_use]
    pub fn display_source(&self) -> DisplaySource {
        match &self.input {
            SurveyInput::File(path) => DisplaySource {
                label: path.to_string_lossy().into_owned(),
                interface: None,
            },
            SurveyInput::Live { interface, .. } => DisplaySource {
                label: self.live_source_label().to_owned(),
                interface: Some(interface.clone()),
            },
        }
    }

    /// Build the checked capture-local to operator-label mapping
    ///
    /// # Errors
    /// Returns an error for duplicate, excessive, or unsafe labels
    pub fn source_labels(&self) -> Result<SourceLabelMap, SourceLabelMapError> {
        let entries = self.sources.iter().map(|mapping| {
            (
                InterfaceId {
                    section: mapping.section,
                    index: mapping.index,
                },
                mapping.label.clone(),
            )
        });
        if self.sources.is_empty() && matches!(self.input, SurveyInput::Live { .. }) {
            return SourceLabelMap::new([(
                InterfaceId {
                    section: 0,
                    index: 0,
                },
                self.live_source_label().to_owned(),
            )]);
        }
        SourceLabelMap::new(entries)
    }

    fn live_source_label(&self) -> &str {
        self.source_label
            .as_deref()
            .or_else(|| {
                self.sources
                    .iter()
                    .find(|mapping| mapping.section == 0 && mapping.index == 0)
                    .map(|mapping| mapping.label.as_str())
            })
            .unwrap_or("live")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiOptions {
    pub input: SurveyInput,
    pub policy: Option<PathBuf>,
    pub format: OutputFormat,
    pub report: ReportOptions,
}

/// Explicit packet selections and byte ranges for one offline comparison
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureCompareOptions {
    pub capture: PathBuf,
    pub left_packet: u32,
    pub right_packet: u32,
    pub left_offset: usize,
    pub right_offset: usize,
    pub length: Option<usize>,
    pub xor_key: Option<Vec<u8>>,
    pub format: OutputFormat,
}

#[cfg(feature = "workbench")]
/// A directional TCP payload range within an explicit capture-record window
#[derive(Clone, Debug, PartialEq, Eq, Args)]
#[command(after_help = STREAMING_HELP)]
pub struct CaptureTcpOptions {
    /// Capture path or - for standard input
    #[arg(value_name = "CAPTURE")]
    pub capture: PathBuf,
    /// First included record; selects directed IP endpoints, ports, and capture/VLAN scope
    #[arg(long, value_parser = super::value::capture_packet_index)]
    pub packet: u32,
    /// Inclusive last included record; omitted windows extend through end of capture
    #[arg(long, value_parser = super::value::capture_packet_index)]
    pub last_packet: Option<u32>,
    /// Raw payload sequence origin; defaults to the selected packet's first payload byte
    #[arg(long)]
    pub sequence: Option<u32>,
    /// Number of payload sequence positions, from 1 to 65535
    #[arg(long, value_parser = super::value::byte_length)]
    pub length: usize,
    #[arg(long, default_value = "text", value_parser = super::value::compare_format)]
    pub format: OutputFormat,
}

/// Operator-defined stable label for one capture-local source interface
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceMapping {
    pub section: u32,
    pub index: u32,
    pub label: String,
}

/// Return whether a stable source label is bounded, printable, and path-neutral
#[must_use]
pub fn valid_source_label(label: &str) -> bool {
    l2_audit::valid_source_label(label)
}

#[cfg(feature = "workbench")]
/// Recover files and other complete byte objects from one capture
#[derive(Clone, Debug, PartialEq, Eq, Args)]
pub struct ExportOptions {
    /// Create a private resumable job
    #[arg(long, value_name = "DIRECTORY", conflicts_with_all = ["refresh", "resume"])]
    pub workspace: Option<PathBuf>,
    /// Resume the workspace given as CAPTURE
    #[arg(long, conflicts_with_all = ["output", "profile", "memory_limit", "refresh", "require_tshark", "cache_max_bytes"])]
    pub resume: bool,
    /// Change working memory while preserving the search plan
    #[arg(long, value_name = "SIZE", value_parser = super::value::memory_limit)]
    pub execution_memory_limit: Option<u64>,
    #[arg(value_name = "CAPTURE")]
    pub capture: PathBuf,
    /// Output directory (default CAPTURE.export)
    #[arg(short, long, value_name = "DIRECTORY")]
    pub output: Option<PathBuf>,
    /// Return status 3 for incomplete `TShark` enrichment
    #[arg(long)]
    pub require_tshark: bool,
    #[command(flatten)]
    pub recovery: RecoveryOptions,
}

#[cfg(feature = "workbench")]
impl ExportOptions {
    /// Tracked memory for this attempt, independent of saved search and checkpoint limits
    #[must_use]
    pub fn working_memory(&self) -> u64 {
        self.execution_memory_limit
            .unwrap_or(self.recovery.memory_limit)
    }
}

#[cfg(feature = "workbench")]
/// Check an existing extraction package without running recovery or reading a cache
#[derive(Clone, Debug, PartialEq, Eq, Args)]
pub struct VerifyExtractOptions {
    /// Directory produced by extract
    pub directory: PathBuf,
    /// Also compare the original capture's length and SHA-256
    #[arg(long, value_name = "CAPTURE")]
    pub source: Option<PathBuf>,
    /// Require a trusted SHA-256 of the exact manifest.json bytes
    #[arg(long, value_name = "DIGEST")]
    pub manifest_sha256: Option<String>,
    /// Write the verification result as JSON
    #[arg(long)]
    pub json: bool,
}

#[cfg(feature = "workbench")]
/// Recovery search effort, ordered from quickest to most thorough
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryProfile {
    Fast,
    #[default]
    Normal,
    Deep,
}

#[cfg(feature = "workbench")]
/// How progress is presented while recovery work is running
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
pub enum ProgressMode {
    #[default]
    Auto,
    Always,
    Never,
    Json,
}

#[cfg(feature = "workbench")]
/// Shared search, cache, reporting, and resource controls for recovery commands
#[derive(Clone, Debug, Args, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "recovery controls are independent CLI switches"
)]
pub struct RecoveryOptions {
    /// Select the search effort: fast, normal, or deep
    #[arg(
        long,
        value_enum,
        hide_possible_values = true,
        default_value = "normal"
    )]
    pub profile: RecoveryProfile,
    /// Recompute and retain prior output
    #[arg(long)]
    pub refresh: bool,
    /// Skip shared recovery cache
    #[arg(long)]
    pub no_cache: bool,
    /// Verify cached content in full before reuse
    #[arg(long)]
    pub strict_cache: bool,
    /// Choose progress output: auto, always, never, or json
    #[arg(long, value_enum, hide_possible_values = true, default_value = "auto")]
    pub progress: ProgressMode,
    /// Limit extraction workers (automatic). Refinement requires 1
    #[arg(long, value_name = "COUNT", value_parser = super::value::nonzero_jobs)]
    pub jobs: Option<usize>,
    /// Hide progress and status
    #[arg(long)]
    pub quiet: bool,
    /// Increase detail (repeatable)
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    pub verbosity: u8,
    /// Recovery budget in bytes, KB/MB/GB/TB or KiB/MiB/GiB/TiB. Linux auto uses available memory (`MemAvailable`, cgroup headroom)
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "auto",
        value_parser = super::value::memory_limit
    )]
    pub memory_limit: u64,
    /// Set the aggregate byte limit for refinement source and manifest reads
    #[arg(skip = RecoveryOptions::default().source_read_limit)]
    pub source_read_limit: u64,
    /// Stage limit excluding `SQLite` state
    #[arg(
        long,
        value_name = "SIZE",
        default_value = format!("{}GiB", RecoveryOptions::CACHE_GIB),
        value_parser = super::value::parse_byte_size
    )]
    pub cache_max_bytes: u64,
}

#[cfg(feature = "workbench")]
impl RecoveryOptions {
    const MEMORY_MIB: u64 = 512;
    pub(super) const SOURCE_GIB: u64 = 4;
    const CACHE_GIB: u64 = 2;
}

#[cfg(feature = "workbench")]
impl Default for RecoveryOptions {
    fn default() -> Self {
        Self {
            profile: RecoveryProfile::Normal,
            refresh: false,
            no_cache: false,
            strict_cache: false,
            progress: ProgressMode::Auto,
            jobs: None,
            quiet: false,
            verbosity: 0,
            memory_limit: Self::MEMORY_MIB << 20,
            source_read_limit: Self::SOURCE_GIB << 30,
            cache_max_bytes: Self::CACHE_GIB << 30,
        }
    }
}

#[cfg(feature = "workbench")]
/// File refinement options and its shared recovery policy
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefineOptions {
    pub input: PathBuf,
    pub output: Option<PathBuf>,
    pub dry_run: bool,
    pub salvage: bool,
    pub recovery: RecoveryOptions,
}

#[cfg(feature = "workbench")]
/// Requested operation on the on-disk recovery cache
#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum CacheCommand {
    /// Show current cache size and entry counts
    Stats,
    /// Remove old cache entries until the selected size is reached
    Prune {
        /// Target cache size, such as 512MiB
        #[arg(long, value_name = "SIZE", value_parser = super::value::parse_byte_size)]
        max_bytes: Option<u64>,
    },
    /// Remove all retained recovery cache entries
    Clear,
}

/// Supported shell formats for generated command completions
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Clone, Debug, PartialEq, Eq, clap::Args, Default)]
#[command(after_help = STREAMING_HELP)]
pub struct CaptureFieldsOptions {
    #[arg(value_name = "CAPTURE")]
    pub capture: PathBuf,
    /// Restrict all selected records to capture metadata, link structure or masked diagnostics
    #[arg(long, default_value = "diagnostic", value_enum)]
    pub redaction: FieldRedaction,
    /// One-based record number
    #[arg(long, value_parser = super::value::capture_packet_index)]
    pub packet: u32,
    /// Optional second record number
    #[arg(long, value_parser = super::value::capture_packet_index)]
    pub compare: Option<u32>,
    /// Read the comparison record from a second saved capture
    #[arg(long, requires = "compare", value_name = "FILE")]
    pub compare_capture: Option<PathBuf>,
    /// Include up to 63 additional one-based records from the first file
    #[arg(long,value_parser=super::value::capture_packet_index)]
    pub also: Vec<u32>,
    /// Select a scalar field or category such as arp.*, repeat for more
    #[arg(long = "field", value_name = "NAME")]
    pub fields: Vec<String>,
    /// Publish to a new file after validating both captures
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(long, default_value = "text", value_enum)]
    pub format: FieldFormat,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum FieldRedaction {
    Metadata,
    Link,
    #[default]
    Diagnostic,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum FieldFormat {
    #[default]
    Text,
    Json,
    Html,
    Csv,
}

impl From<OutputFormat> for FieldFormat {
    fn from(value: OutputFormat) -> Self {
        match value {
            OutputFormat::Text => Self::Text,
            OutputFormat::Json => Self::Json,
            OutputFormat::Html => Self::Html,
        }
    }
}

/// Finite read-only access to one saved assessment on a local socket
#[cfg(all(target_os = "linux", feature = "daemon"))]
#[derive(Clone, Debug, PartialEq, Eq, clap::Args)]
pub struct DaemonOptions {
    #[arg(long, value_name = "PATH")]
    pub socket: PathBuf,
    #[arg(long, value_name = "PATH")]
    pub report: PathBuf,
    /// Maximum accepted connections, including invalid requests
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=128))]
    pub max_clients: u32,
    /// Maximum service lifetime in seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub duration: u64,
}

// Compatibility forms are normalized into this one command model
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Operations(Operations),
    #[cfg(any(feature = "workbench", feature = "live"))]
    Active(l2_active_cli::ActiveArgs),
    Aggregate(AggregateOptions),
    #[cfg(all(target_os = "linux", feature = "daemon"))]
    ReportStdio {
        report: PathBuf,
    },
    #[cfg(feature = "playbook")]
    Playbook {
        path: PathBuf,
        check: bool,
    },
    #[cfg(all(target_os = "linux", feature = "daemon"))]
    Daemon(DaemonOptions),
    #[cfg(feature = "workbench")]
    Investigation(super::InvestigationCommand),
    #[cfg(feature = "workbench")]
    Export(ExportOptions),
    #[cfg(feature = "workbench")]
    VerifyExtract(VerifyExtractOptions),
    #[cfg(feature = "workbench")]
    Refine(RefineOptions),
    #[cfg(feature = "workbench")]
    Cache(CacheCommand),
    Completions(CompletionShell),
    Inspect(PathBuf),
    Relationships(PathBuf),
    Json(PathBuf),
    Observe(PathBuf),
    Wifi(WifiOptions),
    Interfaces,
    Listen {
        interface: String,
        limit: LiveLimit,
    },
    Record {
        interface: String,
        limit: LiveLimit,
        output: PathBuf,
    },
    CaptureCompare(CaptureCompareOptions),
    CaptureFields(CaptureFieldsOptions),
    #[cfg(feature = "workbench")]
    CaptureTcp(CaptureTcpOptions),
    #[cfg(feature = "workbench")]
    Workbench(WorkbenchCommand),
    Assess(SurveyOptions),
    BaselineCreate {
        capture: PathBuf,
        output: PathBuf,
        sources: Vec<SourceMapping>,
        allow_incomplete: bool,
    },
    BaselineCompare {
        baseline: PathBuf,
        capture: PathBuf,
        fail_on_change: bool,
        sources: Vec<SourceMapping>,
    },
    PolicyValidate {
        policy: PathBuf,
    },
    #[cfg(feature = "dev-tools")]
    Dev(super::dev::DevCommand),
}

/// Local maintenance and saved evidence operations
#[derive(Clone, Debug, PartialEq, Eq, clap::Subcommand)]
pub enum Operations {
    /// Summarize wired protocol observations by capture time
    History(HistoryOptions),
    /// Summarize Wi-Fi telemetry by capture time
    AirHistory(HistoryOptions),
    /// Reconcile declared administrative controls with saved observations
    Controls {
        file: PathBuf,
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
    },
    /// Show the installed version and optional build features
    Version {
        #[arg(long)]
        features: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect local runtime prerequisites without opening an interface
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Validate the quality and counts of a saved wired or Wi-Fi assessment
    ReportValidate { report: PathBuf },
    /// Create, sign or verify an offline evidence bundle
    Evidence(super::EvidenceArgs),
    #[cfg(all(target_os = "linux", feature = "daemon"))]
    /// Publish and browse immutable assessment snapshots
    Reports(super::ReportsArgs),
}

#[derive(Clone, Debug, PartialEq, Eq, clap::Args)]
#[command(after_help = STREAMING_HELP)]
pub struct HistoryOptions {
    #[arg(value_name = "FILE")]
    pub capture: PathBuf,
    /// Exit with status 3 if frames fall outside the 4,096 retained windows
    #[arg(long)]
    pub strict_windows: bool,
    /// Width of each time bucket in milliseconds
    #[arg(long, default_value_t=1000,value_parser=clap::value_parser!(u64).range(1..))]
    pub window_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum AggregateFormat {
    #[default]
    Json,
    Html,
    Csv,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, clap::Args)]
pub struct AggregateOptions {
    /// Repeat once per sensor
    #[arg(long = "sensor", value_name = "LABEL=FILE", required = true)]
    pub sensors: Vec<String>,
    /// Declared time intervals and clock uncertainty for each sensor
    #[arg(long, value_name = "FILE")]
    pub windows: Option<PathBuf>,
    #[arg(long,value_enum,default_value_t=AggregateFormat::Json)]
    pub format: AggregateFormat,
    /// Publish to a new file after validating every input
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,
}
