//! Opt-in, read-only diagnostics share one grammar with the command dispatcher

use clap::Subcommand;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum DevCommand {
    /// Print the assessment catalog as JSON
    Catalog,
    /// Print the existing plan field from a JSON report
    #[command(alias = "planner")]
    ShowPlan { report: PathBuf },
    /// Decode one frame or radiotap header
    #[command(subcommand)]
    Decode(DevDecodeCommand),
    /// Read frame metadata from a saved capture
    #[command(subcommand, alias = "pcapng")]
    Capture(CaptureCommand),
    /// Inspect a saved assessment policy
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Compare an input's length with the expected wire size
    #[command(subcommand)]
    Canary(CanaryCommand),
    /// Decode a saved helper message
    #[command(subcommand)]
    Helper(HelperCommand),
    /// Format a JSON file without validating its schema
    #[command(subcommand, alias = "report")]
    Json(JsonCommand),
    #[cfg(feature = "dev-fixtures")]
    /// Inspect built-in test captures
    #[command(subcommand)]
    Fixture(FixtureCommand),
    /// List parser and capture limits
    Limits,
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum DevDecodeCommand {
    /// Decode a hexadecimal Ethernet frame
    Ethernet { hex: String },
    /// Decode the radiotap header in a raw frame file
    Radiotap { capture: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum CaptureCommand {
    /// List frame lengths, link types and source interfaces
    #[command(alias = "blocks")]
    Frames { capture: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum PolicyCommand {
    /// Validate the policy and print its JSON representation
    Dump { policy: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum CanaryCommand {
    /// Check byte length only, without attempting authentication
    #[command(alias = "inspect")]
    Length { file: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum HelperCommand {
    /// Print the fields of one saved protocol message
    Decode { file: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum JsonCommand {
    /// Pretty-print any JSON document
    #[command(alias = "render")]
    Pretty { file: PathBuf },
}

#[cfg(feature = "dev-fixtures")]
#[derive(Clone, Debug, PartialEq, Eq, Subcommand)]
pub enum FixtureCommand {
    /// Print the name and size of a built-in test capture
    Inspect { name: String },
}
