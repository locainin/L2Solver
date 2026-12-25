//! Consolidated developer-tools integration tests

#![cfg(feature = "dev-tools")]

#[path = "dev_integration/dev.rs"]
mod dev;
#[path = "dev_integration/dev_fixtures.rs"]
mod dev_fixtures;
