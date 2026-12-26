#!/usr/bin/env sh
# Writes the texts of the public tests of agent-guard that hold no secret into a
# new folder, one file each. tools/expected/agent-guard.txt lists what is found in
# them all the same.
#
#   sh scripts/agent-guard-texts.sh FOLDER      (needs jq and curl)
set -eu

commit=792d81d99b0d2bf753afa25acdc131abc746c40b
sha256=6f5fe0911d1773c30ee4cb207685803fa1e00b4f165d0b9ffbc5349f4adf66be

mkdir "$1"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSL "https://github.com/94soon/agent-guard/archive/$commit.tar.gz" -o "$work/source.tar.gz"
if command -v sha256sum > /dev/null; then sum=sha256sum; else sum="shasum -a 256"; fi
echo "$sha256  $work/source.tar.gz" | $sum -c - > /dev/null
mkdir "$work/source"
tar -xzf "$work/source.tar.gz" -C "$work/source" --strip-components 1

# Texts with a placeholder such as %R% are left out: they are filled with a value.
jq -r '
  (input_filename | sub(".*/"; "") | sub("\\.json$"; "")) as $file
  | (if type == "array" then .[] else .pairs[] end)
  | if has("pass") then {id: .label, text: .pass}
    elif .expected == "pass" then {id, text}
    else empty end
  | select(.text and (.text | test("%[A-Z]%|\\{\\{[A-Z]+\\}\\}") | not))
  | "\($file)/\(.id | gsub("[^A-Za-z0-9]+"; "-")) \(.text | @base64)"
' "$work"/source/tests/fixtures/key-name-masking.json "$work"/source/tests/fixtures/handback-*.json |
  while read -r name text; do
    mkdir -p "$1/${name%/*}"
    printf %s "$text" | base64 -d > "$1/$name"
  done
echo "$1: $(find "$1" -type f | wc -l) texts"
