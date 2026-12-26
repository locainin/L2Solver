//! One bounded transmit and capture loop shared by active protocols

mod collect;
mod receive;
mod sequence;

#[cfg(test)]
#[path = "../../tests/session/listen.rs"]
mod listen_tests;

#[cfg(test)]
#[path = "../../tests/session/post_read.rs"]
mod post_read_tests;

#[cfg(test)]
#[path = "../../tests/session/burst.rs"]
mod burst_tests;

pub use collect::{
    CLEANUP_SEND_RESERVE, CollectAction, MAX_OBSERVATIONS, collect_bounded, collect_bounded_with,
    collect_burst_until, collect_sequence_until, collect_single_until, deadline_for,
};
pub use receive::{
    exhausted_listen, run_listen_double_tag_until, run_listen_tag_stack_until, run_listen_until,
    send_only_until,
};
#[cfg(test)]
pub use sequence::run_sequence_until;
pub use sequence::{run_burst_until, run_cleanup_sequence_until, run_single_until};
