//! Decode bounded published evidence records into the canonical version-two graph stream

mod decode;
mod sections;
mod stream;

pub use decode::decode_published_evidence;
