#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
updater="$repo_root/scripts/ci/update-ubuntu-apt.sh"
scratch_dir=$(mktemp -d)
trap 'rm -rf -- "$scratch_dir"' EXIT
commands_dir="$scratch_dir/commands"
mkdir -p "$commands_dir"

# Record the root command without changing the host package database
cat > "$commands_dir/sudo" <<'COMMAND'
#!/usr/bin/env bash
set -euo pipefail
[[ $# == 12 && $1 == apt-get ]]
[[ $2 == -o && $3 == Dir::Etc::sourcelist=sources.list.d/ubuntu.sources ]]
[[ $4 == -o && $5 == Dir::Etc::sourceparts=/dev/null ]]
[[ $6 == -o && $7 == APT::Get::List-Cleanup=0 ]]
[[ $8 == -o && $9 == Acquire::Retries=5 ]]
[[ ${10} == -o && ${11} == APT::Update::Error-Mode=any && ${12} == update ]]
: > "$TRACE_FILE"
exit "${UPDATE_STATUS:-0}"
COMMAND
chmod 755 "$commands_dir/sudo"

trace_file="$scratch_dir/sudo"
env PATH="$commands_dir:$PATH" TRACE_FILE="$trace_file" bash "$updater"
[[ -e $trace_file ]]

# An unsuccessful refresh must reach the caller with its original status
status=0
env PATH="$commands_dir:$PATH" TRACE_FILE="$trace_file" UPDATE_STATUS=42 \
  bash "$updater" || status=$?
[[ $status == 42 ]]

printf '%s\n' 'Ubuntu APT updater tests passed'
