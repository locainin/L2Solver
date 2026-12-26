#!/usr/bin/env bash
# APT still resolves versions from freshly authenticated indexes on every runner
set -euo pipefail

install_args=(install -y --no-install-recommends "$@")
cache="${RUNNER_TEMP:-}/apt-downloads"
if [[ -n ${RUNNER_TEMP:-} && -d "$cache" ]]; then
  # APT may accept an existing archive by size alone, so check its expected hash first
  verified=()
  if plan=$(apt-get --print-uris -o Acquire::ForceHash=SHA256 "${install_args[@]}"); then
    while read -r _ name _ digest; do
      [[ "$name" == *.deb && "$name" != */* && "$digest" =~ ^SHA256:[[:xdigit:]]{64}$ ]] || continue
      path="$cache/$name"
      [[ -f "$path" && ! -L "$path" ]] || continue
      if printf '%s  %s\n' "${digest#SHA256:}" "$path" | sha256sum --check --status; then
        verified+=("$path")
      fi
    done <<< "$plan"
  fi
  if (( ${#verified[@]} )); then
    sudo install -m 0644 -t /var/cache/apt/archives/ -- "${verified[@]}"
    printf 'Reused %s verified APT downloads\n' "${#verified[@]}"
  fi
fi

# Missing or stale packages follow the normal download path
sudo env DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Retries=5 "${install_args[@]}"
