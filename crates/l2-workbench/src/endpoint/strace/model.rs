use crate::endpoint::common::{EndpointImportError, source_length};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Data direction observed at the syscall boundary
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IoDirection {
    /// A read or receive syscall copied bytes into the process
    IntoProcess,
    /// A write or send syscall passed bytes out of the process
    OutOfProcess,
}

/// Transport named by a strace socket descriptor annotation
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceTransport {
    /// TCP socket annotation
    Tcp,
    /// UDP socket annotation
    Udp,
}

/// One address and port from a parsed socket descriptor annotation
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SocketEndpoint {
    /// Parsed IPv4 or IPv6 address
    pub address: IpAddr,
    /// Parsed transport port
    pub port: u16,
}

/// Local and peer endpoints printed by strace `-yy`
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SocketTuple {
    /// TCP or UDP transport from the descriptor annotation
    pub transport: TraceTransport,
    /// Local endpoint reported by the operating system
    pub local: SocketEndpoint,
    /// Remote endpoint reported by the operating system
    pub peer: SocketEndpoint,
}

/// One syscall-level byte observation from strace output
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TraceIoEvent {
    /// Process ID printed by strace, when present
    pub pid: Option<u32>,
    /// Supported syscall name
    pub syscall: String,
    /// File descriptor passed to the syscall
    pub fd: Option<i32>,
    /// Direction bytes moved relative to the traced process
    pub direction: IoDirection,
    /// Socket tuple reported by `strace -yy`, when available
    pub socket: Option<SocketTuple>,
    /// Retained bytes printed for the data argument; result and completeness govern transfer claims
    pub bytes: Vec<u8>,
    /// True only when the strace string and syscall result expose every transferred byte
    pub bytes_complete: bool,
    /// Stack frames printed after the syscall by strace `-k`, when supplied
    pub frames: Vec<TraceCodeFrame>,
    /// Syscall return value, or `None` when the line omitted one
    pub return_value: Option<i64>,
    /// Exact syscall line range in the original trace file
    pub source_range: crate::evidence::SourceRange,
    /// Exact quoted second-argument range, absent when strace printed a pointer
    pub data_source_range: Option<crate::evidence::SourceRange>,
}

/// One stack frame line printed by the configured strace unwinder
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TraceCodeFrame {
    /// Module label printed by strace, without independent binary verification
    pub module: Option<String>,
    /// Symbol label printed by the unwinder, when present
    pub symbol: Option<String>,
    /// Offset printed relative to the displayed symbol, not the module base
    pub symbol_offset: Option<u64>,
    /// Process virtual address printed in the frame line
    pub instruction_pointer: Option<u64>,
    /// Original stack-frame line without its line terminator
    pub raw: String,
    /// Exact frame line range in the strace output
    pub source_range: crate::evidence::SourceRange,
}

/// Bounded import of actual strace syscall output
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TraceIoReport {
    /// SHA-256 identity of the exact strace output bytes
    pub source_sha256: String,
    /// Exact source length in bytes
    pub source_length: u64,
    /// Parsed read/write/send/receive observations
    pub events: Vec<TraceIoEvent>,
    /// Supported syscall lines whose string or result was incomplete
    pub incomplete_events: u64,
    /// Relevant syscalls that need a richer decoder
    pub unsupported_io_lines: u64,
    /// Stack-frame lines omitted after parser resource limits
    pub omitted_stack_frames: u64,
    /// Bytes or events omitted after resource limits
    pub omitted_events: u64,
    /// Non-syscall trace lines that were not interpreted
    pub ignored_lines: u64,
    /// False when relevant I/O evidence was incomplete or omitted
    pub complete: bool,
    /// True when the source included at least one stack-frame line
    pub stack_frames_observed: bool,
    /// Limits on what syscall traces establish
    pub limitations: Vec<String>,
}

pub(super) fn empty_report(
    bytes: &[u8],
    source: &str,
) -> Result<TraceIoReport, EndpointImportError> {
    Ok(TraceIoReport {
        source_sha256: source.to_owned(),
        source_length: source_length(bytes)?,
        events: Vec::new(),
        incomplete_events: 0,
        unsupported_io_lines: 0,
        omitted_stack_frames: 0,
        omitted_events: 0,
        ignored_lines: 0,
        complete: true,
        stack_frames_observed: false,
        limitations: vec![
            "Syscall bytes and descriptors are observed; source log authenticity depends on the trace acquisition process".to_owned(),
            "Syscall observations do not establish function identity or static code location".to_owned(),
            "Stack module, symbol, and address labels are strace unwinder output; binary identity and source mapping are not verified".to_owned(),
            "Exact packet correlation requires a unique captured flow and complete byte match".to_owned(),
        ],
    })
}
