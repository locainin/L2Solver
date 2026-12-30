#!/usr/bin/env bash
# Use a neutral test scope like CI while keeping the caller's ancestor slice limits
# TShark must reject a helper that could escape a tighter process or memory limit
set -euo pipefail

run_extraction_cli_tests() {
    setpriv --inh-caps=-all --ambient-caps=-all \
        systemd-run --user --scope --quiet --slice-inherit \
        --property=TasksMax=infinity --property=MemoryMax=infinity \
        --property=MemoryHigh=infinity --property=MemorySwapMax=infinity -- \
        cargo test --locked -p l2-cli --lib --bin l2solver --test workbench_integration "$@"
}

# Keep release qualification reproducible with repository and generated inputs
# External capture suites run only when explicitly selected
if [[ ${1-} == --qualification ]]; then
    cargo test --release --locked -p l2-workbench --lib --test workbench -- --test-threads=3
    run_extraction_cli_tests --release -- --test-threads=3
    for nodes in 10000 100000 1000000; do
        L2_GRAPH_NODES=$nodes L2_GRAPH_LINKS=$((nodes * 10)) bash "$0" --graph-scale
    done
    for check in active-graph-scale frame-scale memory-scale workspace-crash relational-scale; do
        bash "$0" "--$check"
    done
    exit 0
fi

# The reference has four distinct source identities. A warm cache must
# reproduce all of them in source order without repeating recovery
if [[ ${1-} == --relational-scale ]]; then
    scratch=$(mktemp -d)
    trap 'rm -rf -- "$scratch"' EXIT
    unset L2_QUAL_EXPECT_HITS L2_QUAL_ORACLE L2_QUAL_ALLOW_NO_ORACLE
    export L2_QUAL_EXPECTED="$scratch/fixture/expected.png" L2_QUAL_CACHE="$scratch/cache"
    export L2_QUAL_PROFILE=normal
    run_relational_batch() {
        local output="$scratch/$1"
        mkdir "$output"
        L2_QUAL_OUTPUT="$output" L2_QUAL_ACTION=$2 L2_QUAL_LIMIT=$(($3 * 1024 * 1024)) \
            L2_QUAL_WORKERS=$4 L2_QUAL_CASES=$5 \
            cargo test --release --locked -p l2-cli --bin l2solver -- \
                --ignored full_relational_batch_matches_the_independent_fixture_and_fresh_recovery --nocapture
        if [[ $2 == fixture ]]; then
            test -s "$L2_QUAL_EXPECTED"
        else
            test -s "$output/result.json"
        fi
    }
    run_relational_batch fixture fixture 512 1 1
    run_relational_batch small no-cache 64 1 1
    run_relational_batch medium no-cache 128 1 1
    run_relational_batch reference no-cache 512 1 4
    export L2_QUAL_ORACLE="$scratch/reference"
    run_relational_batch parallel no-cache 512 4 4
    run_relational_batch cold strict 512 4 4
    export L2_QUAL_EXPECT_HITS=1
    run_relational_batch warm optional 512 2 4
    exit 0
fi

# Keep the hours-long ordinary extractor replay independently selectable
if [[ ${1-} == --full-captures ]]; then
    : "${L2_CAPTURE_FIXTURES:?Set L2_CAPTURE_FIXTURES to the synthetic capture directory}"
    exec cargo test --release --locked -p l2-cli --test workbench_integration -- \
        --ignored export::qualification::captures::full:: --test-threads="${L2_CAPTURE_PARALLEL:-1}" --nocapture
fi

# Read the four original captures without requiring them in source control
if [[ ${1-} == --capture-regressions ]]; then
    : "${L2_CAPTURE_FIXTURES:?Set L2_CAPTURE_FIXTURES to the synthetic capture directory}"
    cargo test --release --locked -p l2-workbench --test workbench -- \
        --ignored --exact investigation::alternative_ftp::replay::capture_application_matrix --nocapture
    exec cargo test --release --locked -p l2-cli --test workbench_integration -- \
        --ignored export::qualification::captures:: --skip export::qualification::captures::full:: --test-threads=1 --nocapture
fi

# Show the fixed-budget flow sweep separately from the full extraction suite
if [[ ${1-} == --scale ]]; then
    exec cargo test --locked -p l2-cli --test workbench_integration \
        export::qualification::scale:: -- --nocapture --test-threads=1
fi

# The automatic policy depends on the machine running the test
if [[ ${1-} == --memory-scale ]]; then
    exec cargo test --release --locked -p l2-cli --test workbench_integration -- \
        --ignored --exact export::qualification::scale::memory_limits_preserve_the_split_archive --nocapture
fi

# Kill a real extraction after several workspace generations reach disk
if [[ ${1-} == --workspace-crash ]]; then
    exec cargo test --release --locked -p l2-cli --test workbench_integration -- \
        --ignored --exact export::qualification::scale::crash::killed_extraction_matches_uninterrupted_run --nocapture
fi

# Exercise the file screener over generated pages with one known final object
if [[ ${1-} == --frame-scale ]]; then
    exec cargo test --locked --release -p l2-cli --bin l2solver -- \
        --ignored --exact workbench::recovery_executor::frame_queue::scan::tests::hundred_million_occurrences
fi

# Check live append, overflow and every retained relationship in source order
if [[ ${1-} == --active-graph-scale ]]; then
    exec cargo test --locked --release -p l2-workbench --test workbench -- \
        --ignored --exact evidence::disk_graph::active_relationship_scale_qualification --nocapture
fi

# Use the optimized build for the separately sized graph qualification
if [[ ${1-} == --graph-scale ]]; then
    exec cargo test --locked --release -p l2-workbench --test workbench -- \
        --ignored --exact evidence::disk_graph::disk_graph_scale_qualification --nocapture
fi

# Exercise TCP retention, parser limits and evidence round trips before the CLI
cargo test --locked -p l2-workbench --lib --test workbench -- \
    protocol::bootstrap:: protocol::record_proposal:: protocol::repeated_boundary_layouts:: \
    derivation::compression:: derivation::streaming:: job::recovery_transition:: application:: investigation:: reconstruction:: tcp_range:: evidence::ranges:: \
    evidence::case::edges::spill:: recovery::frontier_checkpoint:: evidence::disk_graph:: evidence::published_receipts:: spilled_links_keep_packet_support_separate_from_status job::cache::execution:: \
    evidence::atomic:: evidence::fanout:: evidence::published:: store::flow_frames:: store::multi_flow:: store::perf::cohort_contract \
    --test-threads=3

run_extraction_cli_tests -- \
    investigation:: workbench::collections:: workbench::concatenate:: paged_case_keeps_scheduling_past_legacy_edge_quota \
    validated_inputs_spill_in_sorted_distinct_pages corrupt_or_missing_origins_block_expansion \
    paged_relations_respect_exact_match_budget carrier_plan_counts_distinct_episodes_across_pages \
    duplicate_sessions_across_pages_remain_unresolved job_ui:: result_directory::tests::publication_transition:: \
    result_directory::manifest::verify:: case_snapshot::database:: fast_workspace_candidates workspace_crash_reopens_graph_at_committed_cursor \
    record_discovery_tests::mixed_families::indexed:: record_run:: records::analysis::paged:: indexed_run_retains_rejection_and_short_tail \
    export:: export_help:: workbench::tshark:: recovery_job:: system_memory:: \
    large_cohort_diagnostics large_source_reaches_discovery framing_edge_and_node_quotas \
    native_case_cache_tests:: identity_budget_tests:: framing_discovery_tests:: \
    framing_materialize:: frame_queue:: recovery_issue_receipts:: record_discovery_tests::issue_receipts:: \
    coverage_distinguishes_pending_evidence_and_blockers coverage_rejects_duplicate_and_unrecognized_receipts \
    retry_work_excludes_inference_charged_during_search discovered_record_receipts_keep_candidates_available_for_validation \
    frozen_session_relative_rule full_run_application_requires_independent_frame_boundaries \
    inferred_transform_links_each_duplicate_origin_once arguments::recovery:: --test-threads=3
