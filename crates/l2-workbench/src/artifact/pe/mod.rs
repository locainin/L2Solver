//! Bounded Portable Executable header, section, import, and export inspection

mod headers;
mod tables;

pub(super) use headers::parse;
