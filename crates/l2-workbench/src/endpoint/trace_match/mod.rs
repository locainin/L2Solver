mod bytes;
mod cache;
mod correlate;
mod index;
mod model;
mod provenance;

pub use correlate::correlate_trace_with_capture;
pub use model::{TraceCorrelation, TraceMatchStatus, TracePacketRange};
