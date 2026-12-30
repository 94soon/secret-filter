#!/usr/bin/env sh
# Runs the tests of the crate `guard` of agent-guard with the secret-filter of this
# checkout in place of the released one. Prints Markdown, and fails when a test
# breaks that tools/expected/agent-guard-broken-tests.txt does not name.
#
#   sh scripts/agent-guard-tests.sh FOLDER      (the source of agent-guard; needs jq)
set -eu
folder=$(cd "$1" && pwd)
# Cargo takes the toolchain of the folder it starts in.
cd "$(dirname "$0")/.."
here=$(pwd)
list=tools/expected/agent-guard-broken-tests.txt
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

not_tested() {
  echo "::error::agent-guard was not tested: $1" >&2
  exit 1
}

source="patch.'https://github.com/94soon/secret-filter.git'"
set -- --manifest-path "$folder/Cargo.toml" \
  --config "$source.secret-filter.path='$here'" \
  --config "$source.secret-filter-fake.path='$here/fake'"

# Cargo only warns when it does not use a patch.
cargo metadata --format-version 1 "$@" > "$work/metadata" || not_tested "Cargo cannot read it"
used=$(jq -r '.packages[] | select(.name | startswith("secret-filter")) | .manifest_path' "$work/metadata" | LC_ALL=C sort)
[ "$used" = "$here/Cargo.toml
$here/fake/Cargo.toml" ] || not_tested "it does not use the secret-filter of this checkout"

cargo test -p guard --no-run "$@" >&2 || not_tested "it does not build with this secret-filter"

passes=yes
cargo test -p guard --no-fail-fast "$@" > "$work/log" 2>&1 || passes=no
# Only these lines: what a failed test prints can hold a value that looks secret.
# Each failed test repeats the seed.
grep -E '^ +(Running|Doc-tests) |^test result: |^Set FAKE_SEED=[0-9]+ |^thread .* panicked at [^ ]+:$' "$work/log" |
  awk '!seen[$0]++' >&2
sed -n 's/^test \(.*\) \.\.\. FAILED$/\1/p' "$work/log" | sort > "$work/broken"

# A program that crashed has no result, and the tests it did not reach have no name.
counts=$(awk '
  /^ +(Running|Doc-tests) / { programs++ }
  /^test .* \.\.\. FAILED$/ { named++ }
  /^test result: / { results++; passed += $4; broken += $6 }
  END {
    if (!passed || results != programs || broken != named) exit 1
    print passed " tests of the crate `guard` pass, " broken " break."
  }
' "$work/log") || not_tested "the tests did not run to their end"
[ $passes = yes ] || [ -s "$work/broken" ] || not_tested "cargo test failed without a broken test"

printf '## agent-guard %s\n%s\n\n' "$(git -C "$folder" describe --tags --always)" "$counts"
unnamed=0
while read -r name; do
  reason=$(awk -v start="$name: " 'index($0, start) == 1 { print substr($0, length(start) + 1) }' "$list")
  [ -n "$reason" ] || unnamed=$((unnamed + 1))
  echo "- \`$name\`: ${reason:-**no reason is written**}"
done < "$work/broken"
grep -v '^#' "$list" | while read -r line; do
  grep -qxF -- "${line%%: *}" "$work/broken" || echo "- \`${line%%: *}\` is in the list, but it does not break."
done
if [ "$unnamed" != 0 ]; then
  echo "::error::$unnamed tests of agent-guard break without a reason in $list" >&2
  exit 1
fi
