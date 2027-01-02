#!/usr/bin/env bash
# Runs version.sh in a small repository: which entries give which version, and
# which merges are the one of a release pull request.
#
#   bash .github/scripts/version-test.sh
set -euo pipefail
script=$(realpath "$(dirname "$0")/version.sh")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
failed=0

git init -q
git config user.name test
git config user.email test@example.com
mkdir fuzz python wasm

start() { # VERSION ENTRIES: commits a main with this version and these entries
  printf '[package]\nname = "secret-filter"\nversion = "%s"\nedition = "2024"\n' "$1" > Cargo.toml
  printf '[[package]]\nname = "serde"\nversion = "1.0.0"\n\n[[package]]\nname = "secret-filter"\nversion = "%s"\n' "$1" |
    tee Cargo.lock > fuzz/Cargo.lock
  printf '[build-system]\nrequires = ["maturin==1.0.0"]\n\n[project]\nname = "secret-filter"\nversion = "%s"\n' "$1" > python/pyproject.toml
  printf '{\n  "name": "@94soon/secret-filter",\n  "version": "%s",\n  "type": "module"\n}\n' "$1" > wasm/package.json
  printf '# Changelog\n\n## Unreleased\n%b\n## %s\n\n- Before.\n' "$2" "$1" > CHANGELOG.md
  printf 'gitleaks 8.30.1\ntag = "v%s" }\ninstall --tag v%s name\nget https://github.com/94soon/secret-filter/releases/download/v%s/94soon-secret-filter-%s.tgz\nsee https://github.com/94soon/secret-filter/releases/download/v0.1.0/notes.txt\n' "$1" "$1" "$1" "$1" > README.md
  echo code > code
  git add -A
  git commit -q --allow-empty -m main
}
merge() { git add -A && git commit -qm "a merge"; }
expect() { # pass|fail TEXT COMMAND: a pass prints exactly TEXT, a failure contains it
  local result=pass output
  output=$(bash "$script" "$3" 2>&1) || result=fail
  if [ "$result" != "$1" ] || { [ "$1" = pass ] && [ "$output" != "$2" ]; } || [[ $output != *"$2"* ]]; then
    echo "FAILED: $name: $3 gave $result instead of $1 with \"$2\": $output"
    failed=1
  fi
}

breaking='\n### Breaking\n\n- A call is gone.\n'
improved='\n### Improved\n\n- More is found.\n'
other='\n### Other\n\n- Faster.\n'
while read -r from entries to; do
  name="$entries after $from"
  text=
  for kind in ${entries//+/ }; do text+=${!kind}; done
  start "$from" "$text"
  expect pass "$to" next
done << 'TABLE'
0.2.3 other 0.2.4
0.2.3 improved 0.3.0
0.2.3 breaking 0.3.0
0.9.0 other+improved 0.10.0
1.2.3 other 1.2.4
1.2.3 improved+other 1.3.0
1.2.3 breaking 2.0.0
1.2.3 other+improved+breaking 2.0.0
TABLE

name="no entry"
start 0.2.3 ""
expect pass "" next
expect fail "nothing stands under" prepare
start 0.2.3 '\n### Breaking\n'
expect pass "" next

name="an entry without a known kind"
start 0.2.3 '\n- Something.\n'
expect fail "is not under" next
start 0.2.3 "$other\n### Fixed\n\n- Something.\n"
expect fail "is not under" next
expect fail "is not under" prepare
start 0.2.3 '\n### Breaking\n\n* Something.\n'
expect fail 'does not start with "- "' next

name="no heading for the entries"
echo "# Changelog" > CHANGELOG.md
expect fail "needs one heading" next

name="breaking entries"
start 0.2.3 "$other"
start 0.2.3 "$breaking$other"
expect pass more breaking
start 0.2.3 "${breaking/is gone/\n  went away}$other"
expect pass "" breaking
start 0.2.3 "$breaking- Another one is gone.\n$other"
expect pass more breaking
start 0.2.3 "$breaking$other- Another one is gone.\n"
expect fail "stays there until it is released" breaking
start 0.2.2 "$other"
expect fail "stays there until it is released" breaking

name="the merge of a release pull request"
start 0.2.3 "$breaking$other"
bash "$script" prepare
merge
expect pass 0.3.0 merged
expect pass "" breaking
expect pass "" next
[ "$(cat Cargo.toml Cargo.lock fuzz/Cargo.lock python/pyproject.toml wasm/package.json |
  grep -Ec '^version = "0.3.0"$|^  "version": "0.3.0",$')" = 5 ] ||
  { echo "FAILED: $name: a file has another version"; failed=1; }
[ "$(git show --format= --name-only | xargs)" = "CHANGELOG.md Cargo.lock Cargo.toml README.md fuzz/Cargo.lock python/pyproject.toml wasm/package.json" ] ||
  { echo "FAILED: $name: other files changed"; failed=1; }
[ "$(cat README.md)" = 'gitleaks 8.30.1
tag = "v0.3.0" }
install --tag v0.3.0 name
get https://github.com/94soon/secret-filter/releases/download/v0.3.0/94soon-secret-filter-0.3.0.tgz
see https://github.com/94soon/secret-filter/releases/download/v0.1.0/notes.txt' ] ||
  { echo "FAILED: $name: the README has $(cat README.md)"; failed=1; }
[ "$(git diff HEAD^ -- CHANGELOG.md | grep '^[+-][^+-]')" = "+## 0.3.0" ] ||
  { echo "FAILED: $name: the changelog has another change"; failed=1; }

name="the merge after it"
echo "more code" > code
merge
expect pass "" merged

name="a revert of a release"
start 0.2.3 "$other"
bash "$script" prepare
merge
git revert --no-edit HEAD > /dev/null
expect pass "" merged

name="a release with something else in it"
start 0.2.3 "$other"
bash "$script" prepare
chmod +x code
merge
expect fail "0.2.4 does not come from a release pull request alone" merged

name="a version set by hand"
start 0.2.3 "$other"
sed -i.bak 's/0.2.3/0.3.0/' Cargo.toml
rm Cargo.toml.bak
merge
expect fail "0.3.0 does not come from" merged

[ "$failed" = 0 ] && echo "All versions and merges end as expected."
