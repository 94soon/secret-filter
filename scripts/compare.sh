#!/usr/bin/env sh
# Compares what this checkout finds in the folder of scripts/texts.sh with what
# is expected, with gitleaks, with the packages for TypeScript and Python and, when
# it is given, with another build of the tools, such as that of the main branch.
# Prints Markdown and fails when one of them does not agree.
#
#   sh scripts/compare.sh FOLDER GITLEAKS [OTHER_TOOLS]
#
# Needs jq, bun, the tools built with --release, the package in wasm/dist and a Python
# that has the other package. PYTHON can name it.
# With LOST_IS_FINE=1 a place that OTHER_TOOLS finds and this checkout does not
# find, or finds only in part or in a less certain class, is listed, but is no
# failure.
set -eu
repository=$(cd "$(dirname "$0")/.." && pwd)
tools="$repository/target/release/secret-filter-tools"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export LC_ALL=C
failed=0

cd "$1"
"$tools" snapshot . > "$work/found"

echo "## Texts without a secret"
jq -r 'select(.file | startswith("agent-guard/")) | "\(.file[12:]) \(.rule)"' "$work/found" | sort -u > "$work/harmless"
if grep -v '^#' "$repository/tools/expected/agent-guard.txt" | diff - "$work/harmless" > "$work/diff"; then
  echo "As expected."
else
  failed=1
  printf '```diff\n%s\n```\n' "$(cat "$work/diff")"
fi

"$tools" rules > "$work/own.toml"
for config in "" "$work/own.toml"; do
  echo "## gitleaks 8.30.1${config:+ with rules/own.toml}"
  "$2" dir . --no-banner --log-level error --exit-code 0 --report-format json \
    --report-path "$work/report" ${config:+--config "$config"}
  echo '```'
  "$tools" compare . "$work/report" "$repository/tools/expected/only-gitleaks.txt" || failed=1
  echo '```'
done

echo "## Configurations that extend each other"
"$tools" layers "$repository/tools/layers.toml" "$repository/cases" "$2" || failed=1

echo "## TypeScript and Python"
"$tools" snapshot . all > "$work/found-all"
for all in "" all; do
  # A string of these languages cannot hold the invalid bytes of the texts in bytes/.
  grep -v '"file":"bytes/' "$work/found${all:+-all}" | sort > "$work/native"
  bun "$repository/wasm/snapshot.ts" . $all | sort > "$work/typescript"
  "${PYTHON:-python3}" "$repository/python/tests/snapshot.py" . $all | sort > "$work/python"
  if cmp "$work/native" "$work/typescript" && cmp "$work/native" "$work/python"; then
    echo "The same $(wc -l < "$work/native") findings${all:+ with all options}."
  else
    failed=1
  fi
done
bun "$repository/wasm/snapshot.ts" . masked | sort > "$work/typescript"
"${PYTHON:-python3}" "$repository/python/tests/snapshot.py" . masked | sort > "$work/python"
if cmp "$work/typescript" "$work/python"; then
  echo "The same $(wc -l < "$work/python") masked texts."
else
  failed=1
fi

echo "## Fake secrets in Rust and in TypeScript"
export FAKE_SEED="${FAKE_SEED:-$(date +%s)}"
"$tools" fakes > "$work/rust"
bun "$repository/wasm/fakes.ts" > "$work/typescript"
if cmp "$work/rust" "$work/typescript"; then
  echo "The same $(wc -l < "$work/rust") texts with FAKE_SEED=$FAKE_SEED."
else
  failed=1
fi

if [ $# -gt 2 ]; then
  echo "## Changes"
  "$3" snapshot . > "$work/before"
  status=0
  "$tools" changes "$work/before" "$work/found" || status=$?
  # Any other status than 1 means that the lists were not compared.
  if [ "$status" = 1 ] && [ "${LOST_IS_FINE-}" = 1 ]; then status=0; fi
  [ "$status" = 0 ] || failed=1
fi
exit "$failed"
