//! Case construction joins literal packet facts, candidate bytes, and reproducible analysis

mod applications;
mod artifacts;
mod carriers;
mod ftp;
mod graph;
mod network;
mod run;
mod scope;
mod timestamps;

pub(crate) use run::build_selected_with_case;
pub use run::{
    BuildInput, BuildResult, Record, build, build_selected, build_selected_with_limits,
    build_selected_with_limits_and_memory, build_window, build_with_limits,
};
pub use scope::RecordWindow;
