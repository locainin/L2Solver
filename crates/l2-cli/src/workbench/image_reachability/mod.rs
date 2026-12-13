//! Deterministic PNG pixel classification against complete fixed-point model output

mod columns;
mod mask;
mod receipt;
mod run;

pub(super) use run::run;
