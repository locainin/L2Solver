//! Direct packet-socket link and admission verification inside the active worker

mod admission;
mod io;
mod link;

#[cfg(test)]
#[path = "../../tests/receive/post_read.rs"]
mod post_read_tests;

#[cfg(test)]
#[path = "../../tests/receive/deadline.rs"]
mod deadline_tests;

pub use io::deadline_status;
pub use link::DirectLink;

#[cfg(test)]
use io::{SendRetryResult, post_read_result, send_with_retry};
