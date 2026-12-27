#!/usr/bin/env bash
# The steps of release.yml that look at what is published or add to it. A second
# start with the same version goes on where the first one stopped: the file of a
# published release is the only source for the registries.
#
#   release.sh plan               decides what is left to do for $VERSION
#   release.sh check FILE         checks what npm needs for trusted publishing
#   release.sh release FILE       publishes the release with this one file
#   release.sh publish REGISTRY   copies the file of the release to this registry
#   release.sh verify REGISTRY    waits until the registry serves the same file
#
# With DRY_RUN=true, `plan` says what would stop a release, but goes on.
# release-test.sh runs all of it with stand-ins for gh, git and npm.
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

# Prints a field of a package on a registry, or nothing when it is not there.
published() { # REGISTRY PACKAGE FIELD
  local answer code
  if answer=$(npm view "$2" "$3" --json "--@94soon:registry=$1" 2> /dev/null); then
    [ -z "$answer" ] || jq -r . <<< "$answer"
  else
    code=$(jq -r '.error.code' <<< "$answer")
    [ "$code" = E404 ] || fail "cannot read $package on $1: $code"
  fi
}

integrity_of() {
  echo "sha512-$(openssl dgst -sha512 -binary "$1" | openssl base64 -A)"
}

# Downloads the file of the release and prints its place.
release_file() {
  local folder name="94soon-secret-filter-$VERSION.tgz"
  folder=$(mktemp -d)
  gh release download "$tag" --dir "$folder" --pattern "$name" || fail "cannot download the file of $tag"
  echo "$folder/$name"
}

check_release() {
  local sha256
  sha256=$(sha256sum "$1" | cut -d' ' -f1)
  [ "$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" \
    --jq '"\(.immutable) \(.assets | map(.digest) | join(" "))"')" = "true sha256:$sha256" ] ||
    fail "the release $tag is not immutable or does not hold exactly this file"
}

changes() {
  awk -v heading="## $VERSION" '/^## /{on = $0 == heading; next} on' CHANGELOG.md
}

plan() {
  local next=build packages npm file check result unreleased
  [[ $VERSION =~ ^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}$ ]] || fail "not a version such as 0.1.0"
  [ "$GITHUB_REF" = refs/heads/main ] || refuse "this is not main"
  packages=$(published https://npm.pkg.github.com "$package@$VERSION" dist.integrity)
  npm=$(published https://registry.npmjs.org "$package@$VERSION" dist.integrity)
  if tag_exists; then
    if ! gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" --silent; then
      refuse "the tag $tag exists without a release"
    elif [ -n "$packages" ] && [ -n "$npm" ]; then
      file=$(release_file)
      if [ "$packages $npm" = "$(integrity_of "$file") $(integrity_of "$file")" ]; then
        refuse "$VERSION is published already"
      else
        refuse "$VERSION is published already, but the release and the registries hold different files"
      fi
    elif [ "${DRY_RUN-}" != true ]; then
      next=publish
    fi
  elif [ -n "$packages$npm" ]; then
    refuse "$VERSION is on a registry without a release"
  fi
  if [ "$next" = build ]; then
    # A start by hand builds main as it is now.
    unreleased=$(bash "$(dirname "$0")/version.sh" next)
    [ -z "$unreleased" ] ||
      refuse "main has unreleased entries that $VERSION would not name; leave $VERSION out and merge the next release pull request"
    [ "$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)" = "$VERSION" ] || fail "Cargo.toml has another version"
    [ "$(jq -r .version wasm/package.json)" = "$VERSION" ] || fail "wasm/package.json has another version"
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

# npm publishes without a token only from this version on, and only when the package
# names the repository that the workflow runs in.
check() {
  local npm
  npm=$(npm --version)
  printf '%s\n' 11.5.1 "$npm" | sort -VC || fail "npm $npm is too old for trusted publishing, which needs 11.5.1"
  tar -xzOf "$1" package/package.json |
    jq -e --arg name "$package" --arg url "git+https://github.com/$GITHUB_REPOSITORY.git" \
      '.name == $name and .repository.url == $url' > /dev/null || fail "the package has another name or repository.url"
  echo "npm $npm can publish $package from $GITHUB_REPOSITORY: $(integrity_of "$1")" | tee -a "$GITHUB_STEP_SUMMARY"
}

release() {
  local file=$1 drafts notes id author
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
      printf '\nSHA-256 of `%s`: `%s`\n' "$(basename "$file")" "$(sha256sum "$file" | cut -d' ' -f1)"
    } > "$notes"
    check_main
    # Makes a draft, uploads the file, and then publishes.
    gh release create "$tag" "$file" --target "$GITHUB_SHA" --title "$tag" --notes-file "$notes"
  fi
  # Also reached by a second run of this job after the release was published.
  [ "$(tag_commit)" = "$GITHUB_SHA" ] || fail "$tag is another commit"
  check_release "$file"
  echo "Released $tag" | tee -a "$GITHUB_STEP_SUMMARY"
}

publish() {
  local registry=$1 file integrity there latest dist_tag=latest
  file=$(release_file)
  check_release "$file"
  gh attestation verify "$file" --repo "$GITHUB_REPOSITORY" --deny-self-hosted-runners \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest "$(tag_commit)"
  integrity=$(integrity_of "$file")
  there=$(published "$registry" "$package@$VERSION" dist.integrity)
  if [ -z "$there" ]; then
    latest=$(published "$registry" "$package" dist-tags.latest)
    # An old version that comes late must not become the latest one.
    if [ -n "$latest" ] && [ "$(printf '%s\n' "$latest" "$VERSION" | sort -V | tail -n 1)" != "$VERSION" ]; then
      dist_tag=previous
    fi
    npm publish "$file" --tag "$dist_tag" "--@94soon:registry=$registry"
  elif [ "$there" != "$integrity" ]; then
    fail "$registry has $there, the release has $integrity"
  fi
  echo "$registry has taken $package@$VERSION; not verified yet" | tee -a "$GITHUB_STEP_SUMMARY"
}

verify() {
  local registry=$1 file folder
  file=$(release_file)
  folder=$(mktemp -d)
  # npm may review a new version before anyone can download it: wait up to 30 minutes.
  for _ in {1..60}; do
    # Also fails when the file does not have the SHA-512 that the registry names.
    if npm pack "$package@$VERSION" --prefer-online --pack-destination "$folder" "--@94soon:registry=$registry"; then
      cmp "$file" "$folder/$(basename "$file")" || fail "$registry serves another file than the release"
      echo "$registry serves $package@$VERSION with $(integrity_of "$file")" | tee -a "$GITHUB_STEP_SUMMARY"
      return
    fi
    sleep 30
  done
  fail "$registry has taken $package@$VERSION but does not serve it yet, so it is not verified; re-run this job later"
}

tag=v$VERSION
"$@"
