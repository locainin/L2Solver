//! Bounded TCP payload sequence ranges with source observations and unresolved overlaps
//!
//! This maps captured bytes to an explicit modular sequence range. It does not
//! identify a connection generation or model what an endpoint accepted

mod assemble;
mod memory;
mod model;
mod spans;

use assemble::MAX_DETAILED_SPANS;
pub use assemble::{
    MAX_OBSERVATIONS, MAX_RANGE_BYTES, MAX_RETAINED_BYTES, MAX_SEGMENT_BYTES, RangeError, TcpRange,
};
pub(crate) use memory::range_memory_bound;
pub use model::{Observation, RangeReport, Segment, Span, SpanStatus};
