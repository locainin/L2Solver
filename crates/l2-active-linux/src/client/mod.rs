//! Client-side handle and IPC wire framing for the privileged active helper

mod codec;
mod extended_plan;
mod link;
mod open;

#[cfg(test)]
#[path = "../../tests/client/process.rs"]
mod tests;

#[cfg(test)]
pub use codec::{open_record, write_open_kind};
pub use extended_plan::ExtendedPlan;
pub use link::HelperLink;

#[cfg(test)]
use codec::{decode_receive_reply, expect_open};
#[cfg(test)]
use link::{helper_command, receive_deadline};
