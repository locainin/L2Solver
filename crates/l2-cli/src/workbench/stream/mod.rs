//! Stream-paged capture directory generation

mod manifest;
mod model;
mod pages;
mod run;
mod source;

pub(super) use model::{Page, Source};
pub(super) use run::run;
