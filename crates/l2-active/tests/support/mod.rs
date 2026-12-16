// Included directly rather than re-exported via `mod link; pub use ...` because
// `tests/session/{listen,burst}.rs` load this file via `include!("../support/mod.rs")`
// with `use crate as l2_active;`, and private `mod support;` callers would warn on
// unused `pub use` re-exports of `captured_with_direction`
include!("link.rs");
