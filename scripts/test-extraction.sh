#!/usr/bin/env bash
# Use a neutral test scope like CI while keeping the caller's ancestor slice limits
# TShark must reject a helper that could escape a tighter process or memory limit
set -euo pipefail

# Exercise TCP retention, parser limits and evidence round trips before the CLI
cargo test --locked -p l2-workbench --test workbench -- \
    application:: investigation:: reconstruction:: tcp_range:: evidence::ranges:: \
    evidence::atomic:: store::flow_frames:: store::multi_flow:: store::perf::cohort_contract \
    --test-threads=3

exec setpriv --inh-caps=-all --ambient-caps=-all \
    systemd-run --user --scope --quiet --slice-inherit \
    --property=TasksMax=infinity --property=MemoryMax=infinity \
    --property=MemoryHigh=infinity --property=MemorySwapMax=infinity -- \
    cargo test --locked -p l2-cli --lib --bin l2solver --test workbench_integration -- \
    export:: export_help:: workbench::tshark:: recovery_job:: system_memory:: \
    arguments::recovery:: --test-threads=3
