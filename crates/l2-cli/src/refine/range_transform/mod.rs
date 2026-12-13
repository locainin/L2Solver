//! Discover and process bounded transformations of file-backed objects

mod archive;
mod budget;
mod observation;
mod pipeline;
mod png;
mod queue;
mod ranges;
mod readers;

pub(super) use budget::StreamingBudget;
pub(super) use observation::{Observation, ObservingReader};
#[cfg(not(test))]
use pipeline::StreamObject;
pub(in crate::refine) use pipeline::reserve_stream_object;
#[cfg(test)]
use pipeline::transform_source;
#[cfg(test)]
pub(in crate::refine) use pipeline::{STREAM_IO_BUFFER_BYTES, StreamObject, transform_object};
pub(super) use pipeline::{StreamContext, append_streams};
use pipeline::{omit, omit_formatted};
#[cfg(test)]
use queue::StreamQueue;
use readers::JobReader;
