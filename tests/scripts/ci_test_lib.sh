#!/usr/bin/env bash
# Shared harness helpers for offline CI installer script tests.

init_ci_test() {
  test_label=$1
  repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[1]}")/../.." && pwd)
  installer="$repo_root/$2"
  scratch_dir=$(mktemp -d)
  trap 'rm -rf -- "$scratch_dir"' EXIT
  commands_dir="$scratch_dir/commands"
  mkdir -p "$commands_dir"
}

stub() {
  local path="$commands_dir/$1"
  {
    printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail'
    cat
  } > "$path"
  chmod 755 "$path"
}

stub_curl_copy() {
  stub curl <<'COMMAND'
printf '%s\n' "$@" > "$TRACE_DIR/curl"
[[ $TEST_CASE != download_failure ]] || exit 28
while [[ $# -gt 0 ]]; do
  if [[ $1 == --output ]]; then cp -- "$FIXTURE_ARCHIVE" "$2"; exit; fi
  shift
done
exit 1
COMMAND
}

stub_curl_text() {
  local payload=$1
  stub curl <<COMMAND
printf '%s\n' "\$@" > "\$TRACE_DIR/curl"
[[ \$TEST_CASE != download_failure ]] || exit 28
while [[ \$# -gt 0 ]]; do
  if [[ \$1 == --output ]]; then printf '%s\n' '$payload' > "\$2"; exit; fi
  shift
done
exit 1
COMMAND
}

stub_sha256sum_passthrough() {
  stub sha256sum <<'COMMAND'
[[ $TEST_CASE == wrong_hash ]] && exec "$REAL_SHA256SUM" "$@"
cat > "$TRACE_DIR/checksum"
[[ $TEST_CASE != checksum_failure ]]
COMMAND
}

stub_tar_passthrough() {
  stub tar <<'COMMAND'
touch "$TRACE_DIR/tar"
exec "$REAL_TAR" "$@"
COMMAND
}

fail() {
  printf '%s test failed: %s\n' "$test_label" "$1" >&2
  exit 1
}

run_case() {
  case_name=$1
  shift
  case_dir="$scratch_dir/$case_name"
  mkdir -p "$case_dir"
  # shellcheck disable=SC2034
  if env PATH="$commands_dir:$PATH" TEST_CASE="$case_name" TRACE_DIR="$case_dir" "$@" \
    bash "$installer" > "$case_dir/stdout" 2> "$case_dir/stderr"; then
    case_result=0
  else
    case_result=$?
  fi
}

assert_https_curl() {
  local expected_url=$1 url_label=$2
  grep -Fxq -- '--proto' "$case_dir/curl" || fail 'HTTPS protocol restriction'
  grep -Fxq -- '--proto-redir' "$case_dir/curl" || fail 'HTTPS redirect restriction'
  [[ $(grep -Fxc -- '=https' "$case_dir/curl") == 2 ]] || fail 'HTTPS-only values'
  grep -Fxq -- "$expected_url" "$case_dir/curl" || fail "$url_label"
}
