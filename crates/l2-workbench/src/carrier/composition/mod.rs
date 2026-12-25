mod compose;
mod encode;
mod model;

pub use compose::{compose, derive_composed, search_composed};
pub use model::{
    ComposedDerivationOutcome, ComposedSearchOutcome, CompositionEncoding, CompositionField,
    CompositionOutcome, CompositionPart, CompositionPartReceipt, CompositionPartStatus,
    CompositionReceipt, CompositionRecipe, LengthArithmetic, MAX_COMPOSITION_PARTS,
    PartialBytePadding,
};
