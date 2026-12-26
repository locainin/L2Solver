#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/scripts/ci_test_lib.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/ci_test_lib.sh"
init_ci_test 'Ubuntu APT updater' 'scripts/ci/update-ubuntu-apt.sh'

# Record the root command without changing the host package database
stub sudo <<'COMMAND'
[[ $# == 18 && $1 == apt-get ]]
[[ $2 == -o && $3 == Dir::Etc::sourcelist=sources.list.d/ubuntu.sources ]]
[[ $4 == -o && $5 == Dir::Etc::sourceparts=/dev/null && $6 == -o && $7 == APT::Get::List-Cleanup=0 ]]
[[ $8 == -o && $9 == Acquire::Retries=5 && ${10} == -o && ${11} == APT::Update::Error-Mode=any ]]
[[ ${12} == -o && ${13} == Acquire::Languages=none ]]
[[ ${14} == -o && ${15} == Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false ]]
[[ ${16} == -o && ${17} == Acquire::IndexTargets::deb::CNF::DefaultEnabled=false && ${18} == update ]]
: > "$TRACE_DIR/sudo"
exit "${UPDATE_STATUS:-0}"
COMMAND

run_case success
[[ $case_result == 0 && -e $case_dir/sudo ]] || fail 'expected successful refresh'

# An unsuccessful refresh must reach the caller with its original status
run_case failure UPDATE_STATUS=42
[[ $case_result == 42 ]] || fail "expected status 42, got $case_result"

printf '%s\n' 'Ubuntu APT updater tests passed'
