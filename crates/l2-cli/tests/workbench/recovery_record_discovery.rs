use super::super::framing_materialize::FramingSelectionBasis;
use super::{
    RecoveryOmission, RecoveryPlan, execute, normal_policy, recover_case, recover_case_with_job,
    test_support::{
        add_edge, capture, decode_json_node, fill_case_edges_to_quota as fill_edges_quota,
        fill_case_nodes_to_quota, run_pair, tcp_coverage,
    },
};
use crate::arguments::RecoveryProfile;
use l2_workbench::{
    evidence::{ByteMapping, Case, Edge, EvidenceStatus, SourceRange},
    protocol::{
        ByteField, ByteOrder, FramingKind, IntegerField, LengthMeaning, RecordCount,
        RecordLengthMeaning, RecordSchema,
    },
    recovery::{RecoveryCandidateState, RecoveryResource, RecoveryResult, RecoveryTask},
};
use serde_json::{Value, json};
use std::error::Error;

pub use fixtures::SessionRelativeFixture;
use fixtures::{
    AcceptedFrameMember, InvalidFrameExamples, MaterializationOptions, PrimaryFixture, REPORT_KIND,
    RawDirectionalFixture, TestResult, UnframedSession, add_materialized_session,
    add_materialized_session_with_options, add_session_context, add_synthetic_protocol_fixture,
    add_tcp_run_in_context, add_unframed_sessions, record, synthetic_png,
    synthetic_protocol_record, synthetic_schema, typed_survivor_schemas,
};
use helpers::{
    add_framing_discovery_report, add_unmaterialized_frame, assert_cohort_record_scheduling,
    assert_record_report_quota_rollback, assert_scheduled_record_assemblies,
    assert_synthetic_schema_survives_default_search, candidate_frame_ids, candidate_run_ids,
    decode_report, duplicate_materialized_frame, episode_details, fill_case_edges_to_quota,
    record_candidate, recovery_plan, report_schemas, run_record_discovery_only,
};
use primary_fixture::{
    assert_primary_omissions, assert_primary_report, assert_report_frame_references,
    assert_report_is_evidence_only, build_primary_fixture, report_node,
};
use session_relative_assertions::{
    assert_decoded_frames_feed_record_parser, assert_relational_schema_handoff,
    receipt_has_exact_artifact, selected_record_receipt_ids,
};
pub(super) use session_relative_fixture::build_session_relative_fixture;
pub use session_relative_fixture::build_session_relative_fixture_named;
use session_relative_fixture::{assert_session_relative_recovery, relational_output_sources};

use raw_directional_tests::load_relational_reports;

#[path = "recovery_record_handoff.rs"]
mod record_handoff;

#[path = "recovery_record_discovery_application.rs"]
mod bounded_application;

#[path = "recovery_record_discovery_compact.rs"]
mod compact;

#[path = "recovery_record_issue_receipts.rs"]
mod issue_receipts;

#[path = "recovery_record_family_mixed.rs"]
mod mixed_families;

#[path = "recovery_record_discovery_diagnostics.rs"]
mod diagnostics;

#[path = "recovery_record_discovery/fixtures.rs"]
mod fixtures;
#[path = "recovery_record_discovery/helpers.rs"]
mod helpers;
#[path = "recovery_record_discovery/materialized_tests.rs"]
mod materialized_tests;
#[path = "recovery_record_discovery/omissions_and_quotas_tests.rs"]
mod omissions_and_quotas_tests;
#[path = "recovery_record_discovery/primary_fixture.rs"]
mod primary_fixture;
#[path = "recovery_record_discovery/raw_directional_tests.rs"]
mod raw_directional_tests;
#[path = "recovery_record_discovery/session_relative_assertions.rs"]
mod session_relative_assertions;
#[path = "recovery_record_discovery/session_relative_fixture.rs"]
mod session_relative_fixture;
#[path = "recovery_record_discovery/status_and_exhaustion_tests.rs"]
mod status_and_exhaustion_tests;

#[path = "recovery_record_discovery/published_receipts.rs"]
mod published_receipts;
