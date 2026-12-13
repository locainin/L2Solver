//! Offline evidence commands share the same ordered artifact arguments
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Args, Clone, Debug, PartialEq, Eq)]
pub struct EvidenceArgs {
    #[command(subcommand)]
    pub command: EvidenceCommand,
}

#[derive(Subcommand, Clone, Debug, PartialEq, Eq)]
pub enum EvidenceCommand {
    /// Export a new bundle with a deterministic SHA-256 manifest
    Create {
        /// New directory, never overwritten
        directory: PathBuf,
        #[command(flatten)]
        inputs: Inputs,
        /// Omit payloads and paths. Digests and byte counts remain visible
        #[arg(long)]
        metadata_only: bool,
        /// Publish read-only files and directory on Linux. The owner can restore writes
        #[arg(long)]
        immutable: bool,
        /// Declare a dependency, e.g. report:1=capture:1 or aggregate:1=report:1
        #[arg(long = "link", value_name = "RESULT=SOURCE")]
        links: Vec<String>,
        /// Combined payload limit, including originals in metadata-only mode
        #[arg(long, default_value_t=MAX_BYTES, value_parser=clap::value_parser!(u64).range(1..=MAX_BYTES))]
        max_bytes: u64,
    },
    /// Check every artifact. Supply originals in order for metadata-only bundles
    Verify {
        directory: PathBuf,
        #[command(flatten)]
        inputs: Inputs,
        /// Export verified provenance to a new HTML file outside the bundle
        #[arg(long)]
        html: Option<PathBuf>,
        /// Detached OpenSSL signature outside the bundle
        #[arg(long, requires = "public_key")]
        signature: Option<PathBuf>,
        /// Independently trusted public key in PEM format
        #[arg(long, requires = "signature")]
        public_key: Option<PathBuf>,
    },
    /// Check the bundle and sign its manifest with OpenSSL (Ed25519 recommended)
    Sign {
        directory: PathBuf,
        #[command(flatten)]
        inputs: Inputs,
        /// Local unencrypted PEM signing key passed to OpenSSL
        #[arg(long)]
        private_key: PathBuf,
        /// New detached signature file outside the bundle
        #[arg(long)]
        signature: PathBuf,
    },
}

pub const MAX_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Args, Clone, Debug, PartialEq, Eq)]
pub struct Inputs {
    /// Saved report (repeat in report ID order starting at 1)
    #[arg(long = "report")]
    pub reports: Vec<PathBuf>,
    /// Saved capture (repeatable)
    #[arg(long = "capture")]
    pub captures: Vec<PathBuf>,
    /// Saved policy (repeatable). Bind with --link report:1=policy:1
    #[arg(long = "policy")]
    pub policies: Vec<PathBuf>,
    /// Saved aggregate (repeatable)
    #[arg(long = "aggregate")]
    pub aggregates: Vec<PathBuf>,
}
