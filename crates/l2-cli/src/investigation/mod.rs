//! Capture collections, nested traversal and queries over published evidence
//! Both CLI entry points share this implementation and its verification rules

mod collection_search;
mod collections;
mod management;
mod tree;

pub use collection_search::run as search;
pub use management::{collect, manage};
