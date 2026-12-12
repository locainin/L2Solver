#!/usr/bin/env bash
set -euo pipefail

# Use only the signed Ubuntu source required by release jobs
sudo apt-get \
  -o 'Dir::Etc::sourcelist=sources.list.d/ubuntu.sources' \
  -o 'Dir::Etc::sourceparts=/dev/null' \
  -o 'APT::Get::List-Cleanup=0' \
  -o 'Acquire::Retries=5' \
  -o 'APT::Update::Error-Mode=any' update
