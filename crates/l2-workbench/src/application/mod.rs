//! Bounded application framing candidates for contiguous TCP evidence
//!
//! These parsers describe byte structure and preserve source ranges without
//! selecting a protocol from ports or claiming endpoint intent

mod analyze;
pub mod dns_tcp;
pub mod ftp;
pub mod http;
pub mod smtp;

pub use analyze::{
    ApplicationReport, BudgetOmission, ByteRange, MAX_ENTRIES, MAX_HTTP_HEADER_BYTES,
    MAX_INPUT_BYTES, MAX_LINE_BYTES, ParseContext, ParseReport, ParseStatus, ParserBudget, inspect,
};
pub(crate) use analyze::{
    empty_report, finish_report, record_omission, record_status, unsupported_input,
};
