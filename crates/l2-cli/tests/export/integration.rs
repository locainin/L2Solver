use std::{error::Error, fs, path::Path, process::Command};

#[path = "artifacts.rs"]
mod artifacts;
#[path = "cache_failure.rs"]
mod cache_failure;
#[path = "media.rs"]
mod media;
#[path = "paging_scopes.rs"]
mod paging_scopes;
#[cfg(target_os = "linux")]
#[path = "qualification.rs"]
mod qualification;
#[path = "relational.rs"]
mod relational;
#[path = "repeated.rs"]
mod repeated;
#[path = "integration_support.rs"]
mod support;
#[path = "truncated.rs"]
mod truncated;
#[path = "tshark_export.rs"]
mod tshark_export;
#[path = "tshark_identity.rs"]
mod tshark_identity;
#[path = "xor_messages.rs"]
mod xor_messages;

use artifacts::archive_member_provenance;
use support::*;

#[cfg(target_os = "linux")]
#[path = "verify.rs"]
mod verify;

#[cfg(target_os = "linux")]
#[path = "workspace.rs"]
mod workspace;
