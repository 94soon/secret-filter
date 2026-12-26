#!/usr/bin/env sh
# Collects every text that the comparisons use in a new folder: those in cases/,
# the examples of gitleaks and the harmless texts of agent-guard.
#
#   sh scripts/texts.sh FOLDER      (needs the tools built with --release)
set -eu
cd "$(dirname "$0")/.."

sh scripts/gitleaks-samples.sh "$1"
sh scripts/agent-guard-texts.sh "$1/agent-guard"
target/release/secret-filter-tools unpack cases "$1/cases"
