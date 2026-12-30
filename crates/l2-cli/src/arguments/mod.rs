//! Typed command boundary for offline, live, wireless, and developer tools

mod completions;
#[cfg(feature = "dev-tools")]
pub mod dev;
pub mod evidence;
pub use evidence::EvidenceArgs;
#[cfg(all(target_os = "linux", feature = "daemon"))]
pub mod reports;
#[cfg(all(target_os = "linux", feature = "daemon"))]
pub use reports::{ReportsArgs, ReportsCommand};
mod model;
mod parser;
mod value;

#[cfg(feature = "workbench")]
mod carrier_results;
#[cfg(feature = "workbench")]
mod code_links;
#[cfg(feature = "workbench")]
mod concatenate;
#[cfg(feature = "workbench")]
mod correlation;
#[cfg(feature = "workbench")]
mod decode;
#[cfg(feature = "workbench")]
mod expand;
#[cfg(feature = "workbench")]
mod framing_materialize;
#[cfg(feature = "image-analysis")]
mod image_reachability;
#[cfg(feature = "workbench")]
mod indexed;
#[cfg(feature = "workbench")]
mod investigation;
#[cfg(feature = "workbench")]
pub use investigation::{
    CollectionArgs, InvestigationCommand, StorageCommand, TreeLimits, WorkspaceCommand,
};
#[cfg(feature = "workbench")]
mod journal;
#[cfg(feature = "workbench")]
mod messages;
#[cfg(feature = "workbench")]
mod patterns;
#[cfg(feature = "workbench")]
mod protocol;
#[cfg(feature = "workbench")]
mod reconstruction;
#[cfg(feature = "workbench")]
mod records;
#[cfg(feature = "workbench")]
mod review;
#[cfg(feature = "workbench")]
mod tshark;
#[cfg(feature = "workbench")]
mod workbench;

pub use completions::generate_completions;
#[cfg(feature = "image-analysis")]
pub use image_reachability::{ImageConnectivity, ImageReachabilityArgs, ImageReachabilityModel};
#[cfg(all(target_os = "linux", feature = "daemon"))]
pub use model::DaemonOptions;
pub use model::{
    AggregateFormat, AggregateOptions, CaptureCompareOptions, CaptureFieldsOptions, ColorChoice,
    Command, CompletionShell, DisplaySource, FieldFormat, FieldRedaction, HistoryOptions,
    LiveLimit, MAX_SOURCE_LABEL_BYTES, Operations, OutputFormat, ReportOptions, SourceMapping,
    SurveyInput, SurveyOptions, WifiOptions, valid_source_label,
};
pub use parser::{command, parse, parse_from};
pub use value::decode_hex;

#[cfg(feature = "workbench")]
pub use self::{
    carrier_results::{CarrierResultsArgs, CarrierResultsCommand},
    code_links::CodeLinksArgs,
    concatenate::ConcatenateArgs,
    correlation::{CorrelationArgs, CorrelationResources},
    decode::DecodeArgs,
    expand::ExpandArgs,
    framing_materialize::MaterializeFramesArgs,
    indexed::{IndexedCommand, IndexedFlowArgs},
    journal::{JournalArgs, JournalCommand},
    messages::MessagesArgs,
    model::{
        CacheCommand, CaptureTcpOptions, ExportOptions, ProgressMode, RecoveryOptions,
        RecoveryProfile, RefineOptions, VerifyExtractOptions,
    },
    patterns::PatternReportLimits,
    protocol::ProtocolAnalysisArgs,
    reconstruction::ReconstructionArgs,
    records::{RecordCountSource, RecordsArgs},
    review::ReviewArgs,
    tshark::TsharkOptions,
    value::parse_byte_size,
    workbench::WorkbenchCommand,
};
