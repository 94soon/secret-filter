#!/usr/bin/env bash
# The version follows from the entries under "## Unreleased" in CHANGELOG.md.
# Run it in the root of the repository.
#
#   version.sh next       prints the next version, or nothing without an entry
#   version.sh prepare    gives the entries that version and sets it in every file
#   version.sh breaking   prints the entries under "### Breaking"
#   version.sh merged     prints the version when HEAD merged a release pull request
#
# HEAD is such a merge when it does to its first parent what `prepare` does, and
# nothing else. Another new version is an error, a lower one is a revert.
set -euo pipefail
script=$(realpath "$0")

fail() {
  echo "::error::$1" >&2
  exit 1
}

version_in() { sed -n 's/^version = "\(.*\)"/\1/p' "$1"; }

# Prints the lines under "## Unreleased", each behind its kind.
entries() {
  [ "$(grep -cx '## Unreleased' CHANGELOG.md)" = 1 ] || fail 'CHANGELOG.md needs one heading "## Unreleased"'
  awk '
    /^## / { on = $0 == "## Unreleased"; next }
    !on || !NF { next }
    /^### (Breaking|Improved|Other)$/ { kind = $2; next }
    /^#/ || !kind { exit 1 }
    { print kind ":" $0 }
  ' CHANGELOG.md || fail 'an entry under "## Unreleased" is not under "### Breaking", "### Improved" or "### Other"'
}

next() {
  local kinds major minor patch
  kinds=$(entries | cut -d: -f1)
  [ -n "$kinds" ] || return 0
  [[ $(version_in Cargo.toml) =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || fail "Cargo.toml has no version such as 0.1.0"
  major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]}
  if [[ $kinds = *Breaking* && $major != 0 ]]; then
    echo "$((major + 1)).0.0"
  elif [[ $kinds = *Breaking* || $kinds = *Improved* ]]; then
    echo "$major.$((minor + 1)).0"
  else
    echo "$major.$minor.$((patch + 1))"
  fi
}

prepare() {
  local version
  version=$(next)
  [ -n "$version" ] || fail 'nothing stands under "## Unreleased"'
  sed -i.bak "s/^version = .*/version = \"$version\"/" Cargo.toml
  sed -i.bak "/^name = \"secret-filter\"\$/{n;s/.*/version = \"$version\"/;}" Cargo.lock fuzz/Cargo.lock
  sed -i.bak "s/^  \"version\": .*/  \"version\": \"$version\",/" wasm/package.json
  sed -i.bak "s/^## Unreleased\$/&\\
\\
## $version/" CHANGELOG.md
  rm {.,fuzz}/Cargo.lock.bak {Cargo.toml,wasm/package.json,CHANGELOG.md}.bak
}

breaking() { entries | sed -n 's/^Breaking://p'; }

merged() {
  local work before now
  work=$(mktemp -d)
  mkdir "$work/before" "$work/now"
  git archive HEAD^1 | tar -x -C "$work/before"
  git archive HEAD | tar -x -C "$work/now"
  before=$(version_in "$work/before/Cargo.toml")
  now=$(version_in "$work/now/Cargo.toml")
  [ "$(printf '%s\n' "$before" "$now" | sort -V | tail -n 1)" != "$before" ] || return 0
  (cd "$work/before" && bash "$script" prepare) && diff -r "$work/before" "$work/now" > /dev/null ||
    fail "$now does not come from a release pull request alone; leave the version as it is and write entries under \"## Unreleased\""
  echo "$now"
}

"$@"
