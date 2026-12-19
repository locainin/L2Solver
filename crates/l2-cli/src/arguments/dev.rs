//! Read-only diagnostics for explicit development builds

use clap::Subcommand;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevDecodeCommand {
    Ethernet { hex: String },
    Radiotap { capture: PathBuf },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevCommand {
    Catalog,
    Planner {
        report: PathBuf,
    },
    Decode(DevDecodeCommand),
    PcapNgBlocks {
        capture: PathBuf,
    },
    PolicyDump {
        policy: PathBuf,
    },
    CanaryInspect {
        capture: PathBuf,
    },
    HelperDecode {
        capture: PathBuf,
    },
    ReportRender {
        report: PathBuf,
    },
    #[cfg(feature = "dev-fixtures")]
    FixtureInspect {
        name: String,
    },
    Limits,
}

#[derive(Debug, Subcommand)]
pub(super) enum RawDevCommand {
    Catalog,
    Planner {
        report: PathBuf,
    },
    Decode {
        #[command(subcommand)]
        command: RawDecodeCommand,
    },
    Pcapng {
        #[command(subcommand)]
        command: PcapNgCommand,
    },
    Policy {
        #[command(subcommand)]
        command: DevPolicyCommand,
    },
    Canary {
        #[command(subcommand)]
        command: CanaryCommand,
    },
    Helper {
        #[command(subcommand)]
        command: HelperCommand,
    },
    Report {
        #[command(subcommand)]
        command: ReportCommand,
    },
    #[cfg(feature = "dev-fixtures")]
    Fixture {
        #[command(subcommand)]
        command: FixtureCommand,
    },
    Limits,
}

#[derive(Debug, Subcommand)]
pub(super) enum RawDecodeCommand {
    Ethernet { hex: String },
    Radiotap { capture: PathBuf },
}

#[derive(Debug, Subcommand)]
pub(super) enum PcapNgCommand {
    Blocks { capture: PathBuf },
}

#[derive(Debug, Subcommand)]
pub(super) enum DevPolicyCommand {
    Dump { policy: PathBuf },
}

#[derive(Debug, Subcommand)]
pub(super) enum CanaryCommand {
    Inspect { capture: PathBuf },
}

#[derive(Debug, Subcommand)]
pub(super) enum HelperCommand {
    Decode { capture: PathBuf },
}

#[derive(Debug, Subcommand)]
pub(super) enum ReportCommand {
    Render { report: PathBuf },
}

#[cfg(feature = "dev-fixtures")]
#[derive(Debug, Subcommand)]
pub(super) enum FixtureCommand {
    Inspect { name: String },
}

impl RawDevCommand {
    pub(super) fn finish(self) -> DevCommand {
        match self {
            Self::Catalog => DevCommand::Catalog,
            Self::Planner { report } => DevCommand::Planner { report },
            Self::Decode { command } => DevCommand::Decode(command.finish()),
            Self::Pcapng { command } => match command {
                PcapNgCommand::Blocks { capture } => DevCommand::PcapNgBlocks { capture },
            },
            Self::Policy { command } => match command {
                DevPolicyCommand::Dump { policy } => DevCommand::PolicyDump { policy },
            },
            Self::Canary { command } => match command {
                CanaryCommand::Inspect { capture } => DevCommand::CanaryInspect { capture },
            },
            Self::Helper { command } => match command {
                HelperCommand::Decode { capture } => DevCommand::HelperDecode { capture },
            },
            Self::Report { command } => match command {
                ReportCommand::Render { report } => DevCommand::ReportRender { report },
            },
            #[cfg(feature = "dev-fixtures")]
            Self::Fixture { command } => match command {
                FixtureCommand::Inspect { name } => DevCommand::FixtureInspect { name },
            },
            Self::Limits => DevCommand::Limits,
        }
    }
}

impl RawDecodeCommand {
    fn finish(self) -> DevDecodeCommand {
        match self {
            Self::Ethernet { hex } => DevDecodeCommand::Ethernet { hex },
            Self::Radiotap { capture } => DevDecodeCommand::Radiotap { capture },
        }
    }
}
