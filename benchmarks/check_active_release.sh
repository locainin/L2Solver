#!/usr/bin/env bash
# Exercise packaged executables only inside the existing owned namespace fixtures
set -euo pipefail

if [[ $# -ne 1 ]]; then
    printf 'usage: %s RELEASE_ARCHIVE\n' "$0" >&2
    exit 2
fi

archive=$(realpath -- "$1")
qualified=$(mktemp -d "${TMPDIR:-/tmp}/l2solver-release-check.XXXXXX")
trap 'rm -rf -- "$qualified"' EXIT

# Extract only the fixed executable names and preserve their restricted modes
tar --extract --gzip --file "$archive" --directory "$qualified" \
    --no-same-owner -- l2solver l2solver-active l2solver-active-helper l2-capture-helper
test -x "$qualified/l2solver"
test -x "$qualified/l2solver-active"
test -x "$qualified/l2solver-active-helper"
test -x "$qualified/l2-capture-helper"

# Start the archived main executable through its read-only live-capture path
if ! "$qualified/l2solver" interfaces > "$qualified/interfaces.txt"; then
    printf 'packaged l2solver cannot enumerate live interfaces\n' >&2
    exit 1
fi
IFS= read -r interface_header < "$qualified/interfaces.txt"
if [[ $interface_header != $'NAME\tTYPE\tMODE\tPHY\tMONITOR\tINJECTION' ]]; then
    printf 'packaged l2solver returned an invalid interface table\n' >&2
    exit 1
fi
export L2_TEST_MAIN_BINARY="$qualified/l2solver"
export L2_TEST_ACTIVE_HELPER="$qualified/l2solver-active-helper"

# Only the harnesses come from Nextest. The applications above always come from the candidate
if [[ -n ${L2_QUALIFICATION_DIR:-} ]]; then
    live_tests=(--archive-file "$L2_QUALIFICATION_DIR/live.tar.zst" --workspace-remap "$PWD")
    cli_tests=(--archive-file "$L2_QUALIFICATION_DIR/cli.tar.zst" --workspace-remap "$PWD")
else
    # Local runs and cache misses build both targets before entering any fixture
    live_tests=(--locked --package l2-cli --features live --test live_integration)
    cli_tests=(--locked --package l2-active-cli --test cli)
    cargo nextest run --no-run "${live_tests[@]}"
    cargo nextest run --no-run "${cli_tests[@]}"
fi

run_passive() {
    # The test supplies the archived binary to the owned network-namespace lab
    cargo nextest run "${live_tests[@]}" --no-tests fail --test-threads 1 \
        -E 'test(=live_namespace)'
}

run_selected() {
    local case_name
    for case_name in "$@"; do
        # Run each exact parent separately so an absent test fails the gate
        cargo nextest run "${cli_tests[@]}" --no-tests fail --test-threads 1 \
            -E "test(=$case_name)"
    done
}

# Each fixture proves namespace ownership before creating or changing interfaces
# Missing kernel capabilities fail this qualification with the fixture's reason
run_passive
python3 crates/l2-active-cli/tests/vlan/namespace.py \
    "$L2_TEST_MAIN_BINARY" "$L2_TEST_ACTIVE_HELPER"
run_selected \
    dhcp::dhcp_cli_observes_owned_veth_offer_and_confirms_helper_cleanup \
    ndp::ndp_cli_observes_owned_veth_advertisement_and_confirms_cleanup \
    ndp::global_ndp_cli_requires_a_direct_route_and_observes_the_reply \
    listen::receive_only_cli_commands_observe_owned_veth_frames_and_release_memberships \
    dot1x::dot1x_cli_observes_owned_veth_request_and_confirms_cleanup \
    first_hop::vrrp_disclosure \
    first_hop::hsrp_disclosure \
    switching::real_dtp_cli_observes_claims_without_transmission_or_raw_disclosure \
    switching::real_vtp_cli_observes_claims_without_transmission_or_raw_disclosure \
    switching::real_isl_cli_observes_claims_without_transmission_or_raw_disclosure \
    mpls::owned_veth_mpls_cli_observes_scoped_frames_and_honors_raw_opt_in \
    namespace_tests::real_vlan_canary_assessment_observes_forwarding_and_keeps_silence_inconclusive

# Exercise the standalone CLI and packaged helper against the same owned DHCP fixture
unset L2_TEST_MAIN_BINARY L2_TEST_ACTIVE_MAIN
export L2_TEST_ACTIVE_BINARY="$qualified/l2solver-active"
run_selected \
    dhcp::dhcp_cli_observes_owned_veth_offer_and_confirms_helper_cleanup
