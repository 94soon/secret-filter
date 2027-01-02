#!/usr/bin/env bash
# The version follows from the entries under "## Unreleased" in CHANGELOG.md.
# Run it in the root of the repository.
#
#   version.sh next       prints the next version, or nothing without an entry
#   version.sh prepare    gives the entries that version and sets it in every file
#   version.sh breaking   prints "more" when HEAD adds an entry under "### Breaking"
#   version.sh merged     prints the version when HEAD merged a release pull request
#
# The last two compare HEAD with its first parent. Only a release may take entries
# away from "### Breaking". HEAD merged a release pull request when it does what
# `prepare` does, and nothing else. Another new version is an error, a lower one is
# a revert.
set -euo pipefail
script=$(realpath "$0")

fail() {
  echo "::error::$1" >&2
  exit 1
}

version_in() { git show "$1:Cargo.toml" | sed -n 's/^version = "\(.*\)"/\1/p'; }

# Prints the lines under "## Unreleased", each behind its kind.
entries() {
  [ "$(grep -cx '## Unreleased' CHANGELOG.md)" = 1 ] || fail 'CHANGELOG.md needs one heading "## Unreleased"'
  awk '
    /^## / { on = $0 == "## Unreleased"; next }
    !on || !NF { next }
    /^### (Breaking|Improved|Other)$/ { kind = $2; entry = 0; next }
    kind && /^- / { entry = 1 }
    /^#/ || !entry { exit 1 }
    { print kind ":" $0 }
  ' CHANGELOG.md || fail 'an entry under "## Unreleased" is not under "### Breaking", "### Improved" or "### Other", or does not start with "- "'
}

next() {
  local kinds major minor patch
  # `set -e` is off in the $(next) of prepare.
  kinds=$(entries | cut -d: -f1) || exit 1
  [ -n "$kinds" ] || return 0
  [[ $(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml) =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || fail "Cargo.toml has no version such as 0.1.0"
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
  sed -i.bak "s/^version = .*/version = \"$version\"/" Cargo.toml python/pyproject.toml
  sed -i.bak "/^name = \"secret-filter\"\$/{n;s/.*/version = \"$version\"/;}" Cargo.lock fuzz/Cargo.lock
  sed -i.bak "s/^  \"version\": .*/  \"version\": \"$version\",/" wasm/package.json
  sed -i.bak "s/^## Unreleased\$/&\\
\\
## $version/" CHANGELOG.md
  # The tags for Cargo, the address of the package and its file name.
  sed -i.bak -e "s/tag = \"v[0-9.]*\"/tag = \"v$version\"/" -e "s/--tag v[0-9.]*/--tag v$version/" \
    -e "s|\(94soon/secret-filter/releases/download/\)v[0-9.]*/94soon|\1v$version/94soon|" \
    -e "s/94soon-secret-filter-[0-9.]*\.tgz/94soon-secret-filter-$version.tgz/" README.md
  rm {.,fuzz}/Cargo.lock.bak {Cargo.toml,python/pyproject.toml,wasm/package.json,CHANGELOG.md,README.md}.bak
}

breaking_in() {
  git show "$1:CHANGELOG.md" | awk '
    /^## / { unreleased = $0 == "## Unreleased" }
    /^##/ { on = unreleased && $0 == "### Breaking" }
    on && /^- / { count++ }
    END { print count + 0 }
  '
}

breaking() {
  local before now
  before=$(breaking_in HEAD^1)
  now=$(breaking_in HEAD)
  if [ "$now" -gt "$before" ]; then
    echo more
  # The version is sorted this way round when it is the same or a lower one.
  elif [ "$now" -lt "$before" ] && printf '%s\n' "$(version_in HEAD)" "$(version_in HEAD^1)" | sort -VC; then
    fail 'an entry under "### Breaking" stays there until it is released; its text may change'
  fi
}

merged() {
  local before now work git_dir
  before=$(version_in HEAD^1)
  now=$(version_in HEAD)
  [ "$(printf '%s\n' "$before" "$now" | sort -V | tail -n 1)" != "$before" ] || return 0
  work=$(mktemp -d)
  git_dir=$(git rev-parse --absolute-git-dir)
  # An index of its own leaves the checkout as it is.
  export GIT_INDEX_FILE="$work/index"
  git read-tree HEAD^1
  git checkout-index --all --prefix="$work/tree/"
  (cd "$work/tree" && bash "$script" prepare && git --git-dir="$git_dir" --work-tree=. add --update) &&
    [ "$(git write-tree)" = "$(git rev-parse 'HEAD^{tree}')" ] ||
    fail "$now does not come from a release pull request alone; leave the version as it is and write entries under \"## Unreleased\""
  echo "$now"
}

"$@"
