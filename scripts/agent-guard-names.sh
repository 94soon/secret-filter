#!/usr/bin/env sh
# Compares secret-files/names.toml with the list of agent-guard, as long as that one
# exists: the patterns, their order and their properties. Fails when they differ.
#
#   sh scripts/agent-guard-names.sh FOLDER      (the source of agent-guard)
set -eu
theirs="$1/crates/guard/src"
ours="$(dirname "$0")/../secret-files/names.toml"
if ! [ -e "$theirs/protected-names.txt" ]; then
  echo "::notice::agent-guard has no list of file names any more, so this check can go"
  exit 0
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# There, a constant names the patterns that have samples, and a pattern with a folder
# counts even when the file is committed.
sed -n '/^const RELAXED/,/^];/s/^ *"\(.*\)",$/\1/p' "$theirs/lists.rs" > "$work/with-samples"
grep -v -e '^#' -e '^[[:space:]]*$' "$theirs/protected-names.txt" | while IFS= read -r pattern; do
  line="pattern = \"$pattern\""
  if grep -qxF -- "$pattern" "$work/with-samples"; then line="$line, has_samples = true"; fi
  case $pattern in */*) line="$line, even_committed = true" ;; esac
  printf '%s\n' "$line"
done > "$work/theirs"
# The entries that only secret-files/names.toml has.
more='[a-z0-9-]+-copy|yarnrc'
grep -vE "^  \{ id = \"($more)\"," "$ours" |
  sed -n 's/^  { id = "[^"]*", \(.*\) },$/\1/p' > "$work/ours"

if ! diff "$work/theirs" "$work/ours"; then
  echo "::error::secret-files/names.toml (>) differs from the list of agent-guard (<)" >&2
  exit 1
fi
echo "All $(grep -c '' "$work/ours") names of agent-guard are in secret-files/names.toml."
