#[path = "recovery_coordinator.rs"]
mod coordinator;
#[path = "recovery_embedded.rs"]
mod embedded;
#[path = "recovery_framing.rs"]
mod framing;
mod queue_priority;
#[path = "recovery_records.rs"]
mod records;
mod relational;
#[path = "recovery_support.rs"]
mod support;

pub use framing::exercise_reconstructed_framing;

const MAX_RECOVERY_INPUT_BYTES: usize = 256;

pub fn exercise(input: &[u8]) {
    let input = input
        .get(..input.len().min(MAX_RECOVERY_INPUT_BYTES))
        .unwrap_or_default();

    // Keep each parser independent so one rejected input cannot skip later paths
    coordinator::exercise(input);
    queue_priority::exercise(input);
    framing::exercise(input);
    records::exercise(input);
    embedded::exercise(input);
    relational::exercise(input);
}
