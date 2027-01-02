#!/usr/bin/env bash
# The steps of release.yml that look at what is published or add to it. A second
# start with the same version goes on where the first one stopped: the files of a
# published release are the only source for the registries.
#
#   release.sh plan               decides what is left to do for $VERSION
#   release.sh check FILE         checks what npm needs for trusted publishing
#   release.sh check_versions     the part of it that depends on the runner
#   release.sh release FILE...    publishes the release with exactly these files
#   release.sh publish REGISTRY   copies the npm package of the release to this registry
#   release.sh verify REGISTRY    waits until the registry serves the same file
#   release.sh pypi FOLDER        puts the files of the release that PyPI lacks there
#   release.sh verify_pypi        waits until PyPI serves the same files
#
# With DRY_RUN=true, `plan` says what would stop a release, but goes on.
# release-test.sh runs all of it with stand-ins for curl, gh, git and npm.
set -euo pipefail

package=@94soon/secret-filter

fail() {
  echo "::error::$1" >&2
  exit 1
}

refuse() {
  if [ "${DRY_RUN-}" = true ]; then
    echo "A release would stop here: $1"
  else
    fail "$1"
  fi
}

tag_exists() {
  local status=0
  git ls-remote --exit-code origin "refs/tags/$tag" > /dev/null || status=$?
  case $status in
    0) return 0 ;;
    2) return 1 ;;
    *) fail "cannot read the tags" ;;
  esac
}

tag_commit() {
  gh api "repos/$GITHUB_REPOSITORY/commits/tags/$tag" --jq .sha
}

# Main may move while a release runs, but an old run started again must not
# publish once main has the next version.
check_main() {
  [ "$(gh api -H "Accept: application/vnd.github.raw" "repos/$GITHUB_REPOSITORY/contents/Cargo.toml?ref=main" |
    sed -n 's/^version = "\(.*\)"/\1/p')" = "$VERSION" ] || refuse "main does not have the version $VERSION"
  # GitHub lets this token make no release for a commit with other workflow files
  # than main has.
  [ "$(gh api "repos/$GITHUB_REPOSITORY/contents/.github?ref=main" --jq '.[] | select(.name == "workflows") | .sha')" = \
    "$(git rev-parse HEAD:.github/workflows)" ] ||
    refuse "the workflow files on main have changed since this commit; start Release on main by hand with the version $VERSION"
}

# Prints the hash of $VERSION on a registry, or nothing when it is not there.
published() { # REGISTRY
  local answer code
  if answer=$(npm view "$package@$VERSION" dist.integrity --json "--@94soon:registry=$1" 2> /dev/null); then
    [ -z "$answer" ] || jq -r . <<< "$answer"
  else
    code=$(jq -r '.error.code' <<< "$answer")
    [ "$code" = E404 ] || fail "cannot read $package on $1: $code"
  fi
}

integrity_of() {
  echo "sha512-$(openssl dgst -sha512 -binary "$1" | openssl base64 -A)"
}

# Prints the hash and the name of each file of $VERSION on PyPI.
on_pypi() {
  local answer code
  answer=$(mktemp)
  code=$(curl -sS -o "$answer" -w '%{http_code}' "https://pypi.org/pypi/secret-filter/$VERSION/json") || true
  case $code in
    200) jq -r '.urls[] | "\(.digests.sha256)  \(.filename)"' "$answer" ;;
    404) ;;
    *) fail "cannot read secret-filter on PyPI: $code" ;;
  esac
}

# Prints the names of the Python files that PyPI lacks.
missing_on_pypi() { # FOLDER
  local there ours other
  # `set -e` is off in $(...).
  there=$(on_pypi | sort) || exit 1
  ours=$(cd "$1" && sha256sum secret_filter-* | sort) || fail "the release $tag has no files for PyPI"
  other=$(comm -13 <(echo "$ours") <(echo "$there") | grep .) || true
  [ -z "$other" ] || fail "PyPI has files that the release $tag does not have: $other"
  comm -23 <(echo "$ours") <(echo "$there") | cut -c 67- | sort
}

# Downloads the files of the release and prints their folder.
release_files() {
  local folder
  folder=$(mktemp -d)
  gh release download "$tag" --dir "$folder" || fail "cannot download the files of $tag"
  echo "$folder"
}

check_release() { # FILE...
  local sha256
  sha256=$(sha256sum "$@" | sed 's/^\([0-9a-f]*\).*/sha256:\1/' | sort | xargs)
  [ "$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" \
    --jq '"\(.immutable) \(.assets | map(.digest) | sort | join(" "))"')" = "true $sha256" ] ||
    fail "the release $tag is not immutable or does not hold exactly these files"
}

check_attestation() { # FILE
  gh attestation verify "$1" --repo "$GITHUB_REPOSITORY" --deny-self-hosted-runners \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest "$(tag_commit)"
}

changes() {
  awk -v heading="## $VERSION" '/^## /{on = $0 == heading; next} on' CHANGELOG.md
}

plan() {
  local next=build packages npm pypi folder missing integrity check result unreleased
  [[ $VERSION =~ ^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}$ ]] || fail "not a version such as 0.1.0"
  [ "$GITHUB_REF" = refs/heads/main ] || refuse "this is not main"
  packages=$(published https://npm.pkg.github.com)
  npm=$(published https://registry.npmjs.org)
  pypi=$(on_pypi)
  if tag_exists; then
    if ! gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" --silent; then
      refuse "the tag $tag exists without a release"
    else
      missing=all
      if [ -n "$packages" ] && [ -n "$npm" ] && [ -n "$pypi" ]; then
        folder=$(release_files)
        integrity=$(integrity_of "$folder/$npm_file")
        [ "$packages $npm" = "$integrity $integrity" ] ||
          refuse "$VERSION is published already, but the release and the registries hold different files"
        missing=$(missing_on_pypi "$folder")
      fi
      if [ -z "$missing" ]; then
        refuse "$VERSION is published already"
      elif [ "${DRY_RUN-}" != true ]; then
        next=publish
      fi
    fi
  elif [ -n "$packages$npm$pypi" ]; then
    refuse "$VERSION is on a registry without a release"
  fi
  if [ "$next" = build ]; then
    # A start by hand builds main as it is now.
    unreleased=$(bash "$(dirname "$0")/version.sh" next)
    [ -z "$unreleased" ] ||
      refuse "main has unreleased entries that $VERSION would not name; leave $VERSION out and merge the next release pull request"
    [ "$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)" = "$VERSION" ] || fail "Cargo.toml has another version"
    [ "$(jq -r .version wasm/package.json)" = "$VERSION" ] || fail "wasm/package.json has another version"
    [ "$(sed -n 's/^version = "\(.*\)"/\1/p' python/pyproject.toml)" = "$VERSION" ] ||
      fail "python/pyproject.toml has another version"
    [[ $(changes) =~ [^[:space:]] ]] || fail "CHANGELOG.md has no text under \"## $VERSION\""
    check_main
    # The third required check, PR ticket, runs on pull requests only.
    for check in CI "Secret scan"; do
      # A merge starts CI together with the release, and the check CI appears only
      # when its jobs have ended: wait up to 45 minutes.
      for _ in {1..90}; do
        result=$(gh api -X GET "repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA/check-runs" -f check_name="$check" \
          --jq '[.check_runs[] | select(.app.slug == "github-actions") | .conclusion // "running"] | unique | join(" ")')
        [ "${DRY_RUN-}" != true ] && [[ -z $result || $result = *running* ]] || break
        sleep 30
      done
      [ "$result" = success ] || refuse "the check $check has not passed on $GITHUB_SHA"
    done
  fi
  echo "Next for $VERSION: $next" | tee -a "$GITHUB_STEP_SUMMARY"
  echo "next=$next" >> "$GITHUB_OUTPUT"
}

# npm publishes without a token only from these versions on.
check_versions() {
  local npm node
  npm=$(npm --version)
  node=$(node --version)
  printf '%s\n' 11.5.1 "$npm" | sort -VC && printf '%s\n' v22.14.0 "$node" | sort -VC ||
    fail "npm $npm or Node $node is too old for trusted publishing, which needs 11.5.1 and v22.14.0"
  echo "npm $npm and Node $node are new enough for trusted publishing"
}

# The package also has to name the repository that the workflow runs in.
check() {
  check_versions
  tar -xzOf "$1" package/package.json |
    jq -e --arg name "$package" --arg url "git+https://github.com/$GITHUB_REPOSITORY.git" \
      '.name == $name and .repository.url == $url' > /dev/null || fail "the package has another name or repository.url"
  echo "npm can publish $package from $GITHUB_REPOSITORY: $(integrity_of "$1")" | tee -a "$GITHUB_STEP_SUMMARY"
}

release() { # FILE...
  local file drafts notes id author
  if ! tag_exists; then
    # A draft is what a start that was stopped leaves behind. It was never public.
    drafts=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" \
      --jq ".[] | select(.draft and .tag_name == \"$tag\") | \"\(.id) \(.author.login)\"")
    while read -r id author; do
      [ -n "$id" ] || continue
      [ "$author" = "github-actions[bot]" ] || fail "$author has a draft for $tag; delete it first"
      gh api -X DELETE "repos/$GITHUB_REPOSITORY/releases/$id"
    done <<< "$drafts"
    notes=$(mktemp)
    {
      changes
      printf '\n'
      for file; do
        printf -- '- SHA-256 of `%s`: `%s`\n' "$(basename "$file")" "$(sha256sum "$file" | cut -d' ' -f1)"
      done
    } > "$notes"
    check_main
    # Makes a draft, uploads the files, and then publishes.
    gh release create "$tag" "$@" --target "$GITHUB_SHA" --title "$tag" --notes-file "$notes"
  fi
  # Also reached by a second run of this job after the release was published.
  [ "$(tag_commit)" = "$GITHUB_SHA" ] || fail "$tag is another commit"
  check_release "$@"
  echo "Released $tag" | tee -a "$GITHUB_STEP_SUMMARY"
}

publish() {
  local registry=$1 folder file integrity there releases dist_tag=latest log
  folder=$(release_files)
  check_release "$folder"/*
  file="$folder/$npm_file"
  check_attestation "$file"
  integrity=$(integrity_of "$file")
  there=$(published "$registry")
  if [ -z "$there" ]; then
    # An old version that comes late must not become the latest one. The registry may
    # not show a newer one yet, so the releases decide.
    releases=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" --jq '.[] | select(.draft | not) | .tag_name')
    [ "$(printf '%s\n' "$tag" "$releases" | sort -V | tail -n 1)" = "$tag" ] || dist_tag=previous
    log=$(mktemp)
    # npm refuses a second time a version that it reviews and does not show yet.
    # Whether that is this file is for `verify` to say.
    npm publish "$file" --tag "$dist_tag" "--@94soon:registry=$registry" 2>&1 | tee "$log" ||
      grep -qi "cannot publish over" "$log"
  elif [ "$there" != "$integrity" ]; then
    fail "$registry has $there, the release has $integrity"
  fi
  echo "$registry has taken $package@$VERSION; not verified yet" | tee -a "$GITHUB_STEP_SUMMARY"
}

verify() {
  local registry=$1 file folder code
  file="$(release_files)/$npm_file"
  folder=$(mktemp -d)
  # npm may review a new version before anyone can download it: wait up to an hour.
  for _ in {1..120}; do
    if npm pack "$package@$VERSION" --prefer-online --fetch-retries=0 --pack-destination "$folder" \
      "--@94soon:registry=$registry" 2>&1 | tee "$folder/log"; then
      cmp "$file" "$folder/$(basename "$file")" || fail "$registry serves another file than the release"
      echo "$registry serves $package@$VERSION with $(integrity_of "$file")" | tee -a "$GITHUB_STEP_SUMMARY"
      return
    fi
    code=$(sed -n 's/^npm error code //p' "$folder/log")
    [ "$code" != EINTEGRITY ] || fail "$registry serves another file than it names"
    sleep 30
  done
  fail "$registry has taken $package@$VERSION but does not serve it yet ($code), so it is not verified; re-run this job later"
}

# An action uploads the files of the folder, because only it can trade the OIDC token.
pypi() { # FOLDER
  local folder missing name
  folder=$(release_files)
  check_release "$folder"/*
  missing=$(missing_on_pypi "$folder")
  mkdir -p "$1"
  for name in $missing; do
    check_attestation "$folder/$name"
    cp "$folder/$name" "$1"
  done
  echo "Not on PyPI yet: ${missing:-nothing}" | tee -a "$GITHUB_STEP_SUMMARY"
  echo "missing=$(xargs <<< "$missing")" >> "$GITHUB_OUTPUT"
}

verify_pypi() {
  local folder missing
  folder=$(release_files)
  for _ in {1..20}; do
    missing=$(missing_on_pypi "$folder")
    if [ -z "$missing" ]; then
      echo "PyPI serves the files of $tag" | tee -a "$GITHUB_STEP_SUMMARY"
      return
    fi
    sleep 30
  done
  fail "PyPI does not serve these files yet; re-run this job later: $missing"
}

tag=v$VERSION
npm_file="94soon-secret-filter-$VERSION.tgz"
"$@"
