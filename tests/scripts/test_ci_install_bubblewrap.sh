#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/scripts/ci_test_lib.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/ci_test_lib.sh"
init_ci_test 'bubblewrap installer' 'scripts/ci/install-bubblewrap.sh'

# Keep the archive and build offline while retaining the real tar command
fixture_dir="$scratch_dir/fixture"
mkdir -p "$fixture_dir/bubblewrap-0.13.1"
printf '%s\n' 'fixture source' > "$fixture_dir/bubblewrap-0.13.1/meson.build"
tar -cJf "$scratch_dir/source.tar.xz" -C "$fixture_dir" bubblewrap-0.13.1
real_tar=$(command -v tar)
real_sha256sum=$(command -v sha256sum)

stub curl <<'COMMAND'
printf '%s\n' "$@" > "$TRACE_DIR/curl"
[[ $TEST_CASE != download_failure ]] || exit 28
while [[ $# -gt 0 ]]; do
  if [[ $1 == --output ]]; then cp -- "$FIXTURE_ARCHIVE" "$2"; exit; fi
  shift
done
exit 1
COMMAND

stub sha256sum <<'COMMAND'
[[ $TEST_CASE == wrong_hash ]] && exec "$REAL_SHA256SUM" "$@"
cat > "$TRACE_DIR/checksum"
[[ $TEST_CASE != checksum_failure ]]
COMMAND

stub tar <<'COMMAND'
touch "$TRACE_DIR/tar"
exec "$REAL_TAR" "$@"
COMMAND

stub meson <<'COMMAND'
printf '%s\n' "$*" >> "$TRACE_DIR/meson"
case $1 in
  setup) [[ -f $3/meson.build ]] && mkdir -p "$2" ;;
  compile)
    [[ $2 == -C && $TEST_CASE != build_failure ]]
    cat > "$3/bwrap" <<'BINARY'
#!/usr/bin/env bash
set -euo pipefail
[[ $1 == --version ]]
case $TEST_CASE in
  version_failure) printf '%s\n' 'bubblewrap 0.13.1'; exit 23 ;;
  version_mismatch) printf '%s\n' 'bubblewrap 0.9.0' ;;
  *) printf '%s\n' 'bubblewrap 0.13.1' ;;
esac
BINARY
    chmod 755 "$3/bwrap"
    ;;
  *) exit 1 ;;
esac
COMMAND

stub sudo <<'COMMAND'
printf '%s\n' "$@" > "$TRACE_DIR/sudo"
[[ $# == 6 && $1 == install && $2 == -m && $3 == 0755 && $4 == -- && $6 == /usr/bin/bwrap ]]
cp -- "$5" "$TRACE_DIR/installed"
COMMAND

run_bwrap() {
  run_case "$1" FIXTURE_ARCHIVE="$scratch_dir/source.tar.xz" REAL_TAR="$real_tar" REAL_SHA256SUM="$real_sha256sum"
}

# A successful build checks the published digest before installing the chosen binary
run_bwrap success
[[ $case_result == 0 ]] || fail "success: $(< "$case_dir/stderr")"
assert_https_curl 'https://github.com/containers/bubblewrap/releases/download/v0.13.1/bubblewrap-0.13.1.tar.xz' 'pinned source URL'
grep -Eq '^0e85c8702248b8dd64144f594147553650cdd0e4c951690345faace79c217c4d  .*/bubblewrap\.tar\.xz$' "$case_dir/checksum" || fail 'pinned source digest'
[[ -e $case_dir/tar && -e $case_dir/installed ]] || fail 'source extraction and installation'
grep -q -- '--wrap-mode=nodownload' "$case_dir/meson" || fail 'offline Meson setup'
grep -q -- 'compile -C ' "$case_dir/meson" || fail 'Meson compilation'

# Each failed gate must stop before extraction, compilation, or installation as applicable
for case_name in download_failure checksum_failure wrong_hash build_failure version_mismatch version_failure; do
  run_bwrap "$case_name"
  [[ $case_result != 0 ]] || fail "$case_name: expected failure"
  [[ ! -e $case_dir/installed && ! -e $case_dir/sudo ]] || fail "$case_name: unexpected installation"
  case $case_name in
    download_failure|checksum_failure|wrong_hash)
      [[ ! -e $case_dir/tar && ! -e $case_dir/meson ]] || fail "$case_name: unexpected extraction or build"
      ;;
    build_failure|version_mismatch|version_failure)
      [[ -e $case_dir/tar && -e $case_dir/meson ]] || fail "$case_name: build was not reached"
      ;;
  esac
  [[ $case_name != version_mismatch ]] || grep -Fq -- 'unexpected bubblewrap version; expected 0.13.1' "$case_dir/stderr" || fail 'version mismatch diagnostic'
  [[ $case_name != version_failure ]] || grep -Fq -- 'failed to check bubblewrap version' "$case_dir/stderr" || fail 'failed version check diagnostic'
done

printf '%s\n' 'bubblewrap installer tests passed'
