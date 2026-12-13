//! Offline TCP byte-range reconstruction with explicit selection and evidence bounds

mod classify;
mod model;
mod render;
mod run;
mod selection;

pub use run::run;
