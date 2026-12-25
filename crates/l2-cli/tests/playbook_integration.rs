#![cfg(feature = "playbook")]

#[path = "../../../tests/fixtures/capture_paths.rs"]
mod capture_paths;
#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;

use capture_paths::CapturePaths;
use support::{EXTENDED, WIRED, run};

#[path = "playbook/resources.rs"]
mod resources;

#[path = "playbook_integration/execution.rs"]
mod execution;
#[path = "playbook_integration/reporting.rs"]
mod reporting;
#[path = "playbook_integration/resume.rs"]
mod resume;
#[path = "playbook_integration/support.rs"]
mod support;
