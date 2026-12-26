//! Built-in receipt verification for indexed-flow selection claims

mod model;
mod parse;
mod verify;

pub(super) use model::raw_flow_selection_details_are_valid;
pub use model::{
    IndexFlowSelectionVerification, ReceiptVerificationError, ReceiptVerificationLimits,
};
pub use verify::verify_index_flow_selection;
