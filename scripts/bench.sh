#!/usr/bin/env sh
# Times secret-filter and gitleaks from their start to their end, and calls of
# the TypeScript package. Prints Markdown.
#
#   sh scripts/bench.sh FOLDER GITLEAKS RUNS      (FOLDER is from scripts/texts.sh)
#
# plain: no word of a rule occurs. words: many do, but nothing is found.
# keys: like words, with an AWS, a GitHub and a generic key in the middle.
set -eu
folder=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
tools=target/release/secret-filter-tools
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$tools" snapshot "$folder/found" > "$work/found"
for rule in aws-access-token github-pat generic-api-key; do
  file=$(jq -r "select(.rule == \"$rule\") | .file" "$work/found" | sed -n 1p)
  printf '%s\n' "$(cat "$folder/found/$file")"
done > "$work/three"
for file in "$folder"/cases/none/*.txt; do
  printf '%s\n' "$(cat "$file")"
done > "$work/harmless"

# Repeats a file until it has the size.
fill() {
  while cat "$1"; do :; done 2> /dev/null | head -c "$2"
}
for size in 2000 40000 1000000; do
  half=$((size / 2))
  fill LICENSE "$size" > "$work/$size-plain"
  fill "$work/harmless" "$size" > "$work/$size-words"
  {
    fill "$work/harmless" "$half"
    echo
    cat "$work/three"
    fill "$work/harmless" "$half"
  } > "$work/$size-keys"
done

"$tools" bench "$3" "$work"/*-plain "$work"/*-words "$work"/*-keys \
  + secret-filter "$tools" scan \
  + "secret-filter, all options" "$tools" scan all \
  + "gitleaks 8.30.1" "$2" stdin --no-banner --log-level error --exit-code 0 --redact |
  sed "s#$work/##"
echo
echo "Find and mask in Bun, strings converted:"
echo
bun wasm/bench.ts "$3" "$work"/40000-* "$work"/1000000-* | sed "s#$work/##"
