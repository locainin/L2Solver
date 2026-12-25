use super::{
    AcquisitionOptions, IndexedAnalysisContext, IndexedAnalysisOptions, acquire_indexed_source,
    analyze_indexed_source, analyze_indexed_source_with_context, source_coverage,
};
use crate::capture_fixtures as captures;
use l2_pcap::CaptureSource;
use l2_workbench::{
    job::{
        Counter, Job, Phase, PhaseState,
        cache::{Cache, CacheReadPolicy, SourceFingerprint, SourceIdentity, StageKey, StageStatus},
    },
    reconstruction::Limits,
    store::{IngestReceipt, Options, SCHEMA_VERSION, Store},
};
use serde_json::json;
use std::{
    error::Error,
    fs,
    io::Cursor,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use index_support::{
    LLDP_CAPTURE, STP_CAPTURE, capture_with_lldp_and_tcp, cooked_flow_capture, open_test_cache,
    single_flow_capture, source_alias_key, source_index_key,
};

#[path = "full_source/cache/cases.rs"]
mod native_case_cache_tests;

#[path = "full_source/cache/corruption.rs"]
mod cache_corruption_tests;

#[path = "full_source/cache/quota.rs"]
mod cache_quota_tests;

#[path = "full_source/cache/source_identity.rs"]
mod cache_source_identity_tests;

#[path = "full_source/index_concurrency.rs"]
mod index_concurrency;
#[path = "full_source/index_receipts.rs"]
mod index_receipts;
#[path = "full_source/index_support.rs"]
mod index_support;
