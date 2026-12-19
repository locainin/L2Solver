#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;

#[path = "arguments/common.rs"]
mod common;
#[path = "arguments/concatenate.rs"]
mod concatenate;
#[path = "arguments/decode.rs"]
mod decode;
#[path = "arguments/expand.rs"]
mod expand;
#[path = "arguments/extract.rs"]
mod extract;
#[path = "arguments/help_and_completions.rs"]
mod help_and_completions;
#[cfg(feature = "image-analysis")]
#[path = "arguments/image_reachability.rs"]
mod image_reachability;
#[path = "arguments/reconstruction.rs"]
mod reconstruction;
#[path = "arguments/records.rs"]
mod records;
#[path = "arguments/recovery.rs"]
mod recovery;
