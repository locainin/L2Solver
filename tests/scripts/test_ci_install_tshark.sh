#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=tests/scripts/ci_test_lib.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/ci_test_lib.sh"
init_ci_test 'tshark installer' 'scripts/ci/install-tshark.sh'

# Replace host-changing commands while recording their inputs and order
stub lsb_release <<'COMMAND'
case $1 in
  -is) [[ $TEST_CASE == wrong_vendor ]] && printf '%s\n' Debian || printf '%s\n' Ubuntu ;;
  -cs) [[ $TEST_CASE == wrong_release ]] && printf '%s\n' jammy || printf '%s\n' noble ;;
  *) exit 1 ;;
esac
COMMAND

stub dpkg <<'COMMAND'
[[ $1 == --print-architecture ]]
[[ $TEST_CASE == wrong_arch ]] && printf '%s\n' arm64 || printf '%s\n' amd64
COMMAND

stub curl <<'COMMAND'
printf '%s\n' "$@" > "$TRACE_DIR/curl"
[[ $TEST_CASE != download_failure ]] || exit 28
while [[ $# -gt 0 ]]; do
  if [[ $1 == --output ]]; then printf '%s\n' 'fixture key' > "$2"; exit; fi
  shift
done
exit 1
COMMAND

stub gpg <<'COMMAND'
case " $* " in
  *' --show-keys '*)
    printf '%s\n' 'pub:-:4096:1:1234:::::::::'
    if [[ $TEST_CASE == wrong_key ]]; then
      printf '%s\n' 'fpr:::::::::0000000000000000000000000000000000000000:'
    else
      printf '%s\n' 'fpr:::::::::A2E402B85A4B70CD78D8A3D9D875551314ECA0F0:'
    fi
    [[ $TEST_CASE == extra_key ]] && printf '%s\n' 'pub:-:4096:1:5678:::::::::'
    [[ $TEST_CASE == key_command_failure ]] && exit 23 || true
    ;;
  *' --dearmor '*)
    touch "$TRACE_DIR/dearmor"
    while [[ $# -gt 0 ]]; do
      if [[ $1 == --output ]]; then printf '%s\n' 'fixture keyring' > "$2"; exit; fi
      shift
    done
    exit 1
    ;;
  *) exit 1 ;;
esac
COMMAND

stub sudo <<'COMMAND'
printf '%s\n' "$*" >> "$TRACE_DIR/sudo"
# Any later root command after a failed refresh must also fail the test
[[ -e $TRACE_DIR/update ]] && : > "$TRACE_DIR/after-update"
case $1 in
  install)
    [[ $# == 6 && $2 == -m && $3 == 0644 && $4 == -- ]]
    case $6 in
      /usr/share/keyrings/wireshark-stable-ppa.gpg) cp -- "$5" "$TRACE_DIR/keyring" ;;
      /etc/apt/sources.list.d/wireshark-stable-ppa.list) cp -- "$5" "$TRACE_DIR/source" ;;
      *) exit 1 ;;
    esac
    ;;
  debconf-set-selections) cat > "$TRACE_DIR/debconf" ;;
  apt-get)
    [[ $# == 12 && $2 == -o && $3 == Dir::Etc::sourcelist=sources.list.d/wireshark-stable-ppa.list ]]
    [[ $4 == -o && $5 == Dir::Etc::sourceparts=/dev/null && $6 == -o && $7 == APT::Get::List-Cleanup=0 ]]
    [[ $8 == -o && $9 == Acquire::Retries=5 && ${10} == -o && ${11} == APT::Update::Error-Mode=any && ${12} == update ]]
    : > "$TRACE_DIR/update"
    [[ $TEST_CASE != update_failure ]]
    ;;
  env)
    [[ $2 == DEBIAN_FRONTEND=noninteractive && $3 == apt-get && $4 == -o && $5 == Acquire::Retries=5 && $6 == install ]]
    : > "$TRACE_DIR/apt-install"
    [[ $TEST_CASE != install_failure ]]
    ;;
  *) exit 1 ;;
esac
COMMAND

stub apt-get <<'COMMAND'
: > "$TRACE_DIR/apt-install"
exit 99
COMMAND
ln -s apt-get "$commands_dir/apt"

stub stat <<'COMMAND'
[[ $1 == -c && $2 == '%u:%g:%a' && $3 == /usr/bin/dumpcap ]]
[[ $TEST_CASE != stat_failure ]]
[[ $TEST_CASE == unsafe_mode ]] && printf '%s\n' '0:0:4755' || printf '%s\n' '0:0:755'
COMMAND

stub getcap <<'COMMAND'
[[ $1 == /usr/bin/dumpcap ]]
[[ $TEST_CASE != getcap_failure ]]
[[ $TEST_CASE == unsafe_capabilities ]] && printf '%s\n' '/usr/bin/dumpcap cap_net_raw=ep' || true
COMMAND

stub tshark <<'COMMAND'
[[ $1 == --version ]]
case $TEST_CASE in
  wrong_version) printf '%s\n' 'TShark (Wireshark) 4.6.9.' ;;
  wrong_version_prefix) printf '%s\n' 'TShark (Wireshark) 4.6.100.' ;;
  *) printf '%s\n' 'TShark (Wireshark) 4.6.10.' ;;
esac
[[ $TEST_CASE != version_failure ]] || exit 23
COMMAND

# A successful install trusts only the verified PPA key and pins every release package
run_case success
[[ $case_result == 0 ]] || fail "success: $(< "$case_dir/stderr")"
assert_https_curl 'https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xA2E402B85A4B70CD78D8A3D9D875551314ECA0F0' 'verified key URL'
grep -Fxq -- 'deb [arch=amd64 signed-by=/usr/share/keyrings/wireshark-stable-ppa.gpg] https://ppa.launchpadcontent.net/wireshark-dev/stable/ubuntu noble main' "$case_dir/source" || fail 'scoped PPA source'
grep -Fxq -- 'wireshark-common wireshark-common/install-setuid boolean false' "$case_dir/debconf" || fail 'unprivileged dumpcap selection'
[[ -e $case_dir/update ]] || fail 'scoped PPA update'
[[ -e $case_dir/apt-install ]] || fail 'package installation was not recorded'
grep -Fq -- 'apt-get -o Acquire::Retries=5 install' "$case_dir/sudo" || fail 'install retries'
for package in tshark wireshark-common libwireshark19 libwiretap16 libwsutil17 libwireshark-data; do
  grep -Fq -- "$package=4.6.10-1~ubuntu24.04.0~ppa2" "$case_dir/sudo" || fail "pinned package: $package"
done

# A rejected key must never reach root-owned repository configuration
for case_name in wrong_vendor wrong_release wrong_arch download_failure wrong_key extra_key key_command_failure; do
  run_case "$case_name"
  [[ $case_result != 0 && ! -e $case_dir/sudo ]] || fail "$case_name: unexpected root command"
done
for case_name in wrong_vendor wrong_release wrong_arch; do
  grep -Fq -- 'TShark CI installation requires Ubuntu 24.04 (noble) amd64' "$scratch_dir/$case_name/stderr" || fail "$case_name: missing platform diagnostic"
done

# Failed package or runtime checks must keep the installer in a failed state
for case_name in update_failure install_failure unsafe_mode unsafe_capabilities stat_failure getcap_failure wrong_version wrong_version_prefix version_failure; do
  run_case "$case_name"
  [[ $case_result != 0 ]] || fail "$case_name: expected failure"
done
[[ -e $scratch_dir/update_failure/update ]] || fail 'failed update was not attempted'
[[ ! -e $scratch_dir/update_failure/apt-install && ! -e $scratch_dir/update_failure/after-update ]] || fail 'install attempted after failed update'
grep -Fq -- 'failed to check TShark version' "$scratch_dir/version_failure/stderr" || fail 'failed version command diagnostic'

printf '%s\n' 'tshark installer tests passed'
