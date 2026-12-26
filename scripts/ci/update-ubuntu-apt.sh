#!/usr/bin/env bash
set -euo pipefail

# Refresh the signed Ubuntu source without translations, desktop icons or command suggestions
sudo apt-get \
  -o 'Dir::Etc::sourcelist=sources.list.d/ubuntu.sources' \
  -o 'Dir::Etc::sourceparts=/dev/null' \
  -o 'APT::Get::List-Cleanup=0' \
  -o 'Acquire::Retries=5' \
  -o 'APT::Update::Error-Mode=any' \
  -o 'Acquire::Languages=none' \
  -o 'Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false' \
  -o 'Acquire::IndexTargets::deb::CNF::DefaultEnabled=false' update
