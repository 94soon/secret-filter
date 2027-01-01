#!/usr/bin/env sh
# Compares the names of secret files with those of agent-guard, as long as it has a list:
# the patterns, their order and their properties at the start of secret-files/names.toml,
# and the words and extensions of samples in src/file_names.rs. Fails when they differ.
#
#   sh scripts/agent-guard-names.sh FOLDER      (the source of agent-guard)
set -eu
theirs="$1/crates/guard/src"
here="$(dirname "$0")/.."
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

if ! [ -s "$work/theirs" ]; then
  echo "::error::this script cannot read the list of agent-guard" >&2
  exit 1
fi

# As many of the first entries here. Later ones are not compared.
entry='^  { id = "[^"]*", \(.*\) },$'
sed -n "s/$entry/\1/p" "$here/secret-files/names.toml" |
  head -n "$(grep -c '' "$work/theirs")" > "$work/ours"
# A line in another form would not be compared, so there may be none.
if sed -e "/$entry/d" -e '/^ *#/d' -e '/^$/d' -e '/^names = \[$/d' -e '/^]$/d' \
  "$here/secret-files/names.toml" | grep .; then
  echo "::error::secret-files/names.toml has the lines above, which this script cannot read" >&2
  exit 1
fi

# The texts of the array that starts with $2 in the file $1.
array() {
  awk -v start="$2" 'index($0, start) { on = 1 } on { print } on && /\];/ { exit }' "$1" |
    grep -o '"[^"]*"'
}
for names in "starts FIRST_WORDS" "ends LAST_WORDS" "stems STEMS" "code EXTENSIONS"; do
  echo "$names" | tee -a "$work/theirs" >> "$work/ours"
  array "$theirs/lists.rs" "let ${names% *} = [" >> "$work/theirs"
  array "$here/src/file_names.rs" "const ${names#* }: [" >> "$work/ours"
done

if ! diff "$work/theirs" "$work/ours"; then
  echo "::error::the names of secret files here (>) differ from those of agent-guard (<)" >&2
  exit 1
fi
echo "All names of agent-guard are here: $(grep -c '^pattern' "$work/ours") entries, $(grep -c '^"' "$work/ours") words."
