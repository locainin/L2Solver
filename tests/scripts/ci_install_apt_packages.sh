#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/scripts/ci_test_lib.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/ci_test_lib.sh"
init_ci_test 'APT package cache' 'scripts/ci/install-apt-packages.sh'

export RUNNER_TEMP="$scratch_dir/runner"
cache="$RUNNER_TEMP/apt-downloads"
stub apt-get <<'COMMAND'
[[ "$*" == *'--print-uris'* && "$*" == *'Acquire::ForceHash=SHA256'* ]]
[[ $TEST_CASE != lookup_failure ]] || exit 1
hash=$(printf 'valid' | sha256sum)
for name in match corrupt missing symlink ../outside; do
  printf "'https://example.invalid/%s' %s.deb 5 SHA256:%s\n" "$name" "$name" "${hash%% *}"
done
printf "'ignored' weak.deb 5 MD5Sum:%s\n" "${hash%% *}"
COMMAND

stub sudo <<'COMMAND'
case "$1" in
  install)
    printf '%s\n' "$@" > "$TRACE_DIR/copied"
    ;;
  env)
    [[ "$*" == 'env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 install -y --no-install-recommends' ]]
    touch "$TRACE_DIR/install"
    [[ $TEST_CASE != install_failure ]]
    ;;
  *) exit 1 ;;
esac
COMMAND

run_case cold
[[ $case_result == 0 && -e $case_dir/install && ! -e $case_dir/copied ]] || fail 'cold install'

mkdir -p "$cache"
for name in match weak ../outside; do printf 'valid' > "$cache/$name.deb"; done
printf 'wrong' > "$cache/corrupt.deb"
ln -s match.deb "$cache/symlink.deb"
run_case warm
[[ $case_result == 0 && -e $case_dir/install ]] || fail "warm install: $(< "$case_dir/stderr")"
[[ $(grep -c '\.deb$' "$case_dir/copied") == 1 ]] || fail 'unexpected cached package'
grep -Fxq -- "$cache/match.deb" "$case_dir/copied" || fail 'missing verified download'

run_case lookup_failure
[[ $case_result == 0 && -e $case_dir/install && ! -e $case_dir/copied ]] || fail 'fallback install'
run_case install_failure
[[ $case_result != 0 && -e $case_dir/install ]] || fail 'failed installation was ignored'
printf '%s\n' 'APT package cache tests passed'
