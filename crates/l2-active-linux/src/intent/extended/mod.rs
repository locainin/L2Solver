//! Typed extended operations kept out of the legacy intent dispatch tables

mod builders;
mod decode;
mod encode;
mod plan;
mod validate;
mod wire_helpers;

pub use decode::decode_open;
pub use plan::{ExtendedIntentKind, VrrpFamily, tags_for_capability};
