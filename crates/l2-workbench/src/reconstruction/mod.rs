//! Bounded fragment candidates and TCP episodes without an endpoint overlap policy

mod engine;
mod fragments;
mod handshake;
mod model;
mod sessions;
mod stream;

pub(crate) use engine::IncompleteHeader;
use engine::{RangeKind, SequenceBudget, Transport};
pub use engine::{ReconstructionError, Reconstructor};
pub use handshake::{HandshakeAssessment, HandshakeMatch, HandshakeStatus};
pub use model::{
    ByteRun, Coverage, Datagram, Endpoint, InputSelection, Limits, Origin, ReconstructionReport,
    RecordRetentionLimit, RecordRetentionStatus, Stream, TcpSession, UdpMessage,
};

#[cfg(test)]
#[path = "../../tests/reconstruction/drop_order_internal.rs"]
mod drop_order_internal;

#[cfg(test)]
#[path = "../../tests/reconstruction/range_admission_internal.rs"]
mod range_admission_internal;
