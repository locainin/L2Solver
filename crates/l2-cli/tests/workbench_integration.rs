//! Consolidated workbench integration tests

#![cfg(feature = "workbench")]

#[path = "../../../tests/fixtures/captures.rs"]
pub mod captures;

#[path = "support/archive.rs"]
mod archive_support;
#[path = "support/help.rs"]
mod help_support;
#[path = "support/packet.rs"]
mod packet_support;
#[path = "support/pcap.rs"]
mod pcap_support;
#[path = "support/png.rs"]
mod png_support;

#[path = "arguments/mod.rs"]
mod arguments;
#[path = "workbench_integration/cache.rs"]
mod cache;
#[path = "capture_tcp/mod.rs"]
mod capture_tcp;
#[path = "workbench_integration/collection.rs"]
mod collection;
#[path = "workbench_integration/collection_authority.rs"]
mod collection_authority;
#[path = "workbench_integration/collection_loss.rs"]
mod collection_loss;
#[path = "export/integration.rs"]
mod export;
#[path = "workbench_integration/export_help.rs"]
mod export_help;
#[path = "workbench/mod.rs"]
mod workbench;
