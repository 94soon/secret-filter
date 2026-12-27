#!/usr/bin/env bash
# The steps of release.yml that look at what is published or add to it. A second
# start with the same version goes on where the first one stopped: the file of a
# published release is the only source for GitHub Packages.
#
#   release.sh plan               decides what is left to do for $VERSION
#   release.sh release FILE       publishes the release with this one file
#   release.sh package            copies the file of the release to GitHub Packages
#
# With DRY_RUN=true, `plan` says what would stop a release, but goes on.
set -euo pipefail

package=@94soon/secret-filter
registry=https://npm.pkg.github.com

fail() {
  echo "::error::$1"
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

# Prints the hash of the published package, or nothing when there is none.
package_integrity() {
  local answer
  if answer=$(npm view "$package@$VERSION" dist.integrity --json "--@94soon:registry=$registry" 2> /dev/null); then
    jq -r . <<< "$answer"
  elif [ "$(jq -r '.error.code' <<< "$answer")" != E404 ]; then
    fail "cannot read $package on GitHub Packages: $(jq -r '.error.code' <<< "$answer")" >&2
  fi
}

changes() {
  awk -v heading="## $VERSION" '/^## /{on = $0 == heading; next} on' CHANGELOG.md
}

plan() {
  local next=build integrity
  [[ $VERSION =~ ^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}$ ]] || fail "not a version such as 0.1.0"
  integrity=$(package_integrity)
  if tag_exists; then
    if ! gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" --silent; then
      refuse "the tag $tag exists without a release"
    elif [ -n "$integrity" ]; then
      refuse "$VERSION is published already"
    elif [ "${DRY_RUN-}" != true ]; then
      next=package
    fi
  elif [ -n "$integrity" ]; then
    refuse "$VERSION is on GitHub Packages without a release"
  fi
  if [ "$next" = build ]; then
    [ "$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)" = "$VERSION" ] || fail "Cargo.toml has another version"
    [ "$(jq -r .version wasm/package.json)" = "$VERSION" ] || fail "wasm/package.json has another version"
    [[ $(changes) =~ [^[:space:]] ]] || fail "CHANGELOG.md has no text under \"## $VERSION\""
    [ "$GITHUB_REF" = refs/heads/main ] || refuse "this is not main"
    # The third required check, PR ticket, runs on pull requests only.
    for check in CI "Secret scan"; do
      [ "$(gh api -X GET "repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA/check-runs" -f check_name="$check" \
        --jq '[.check_runs[] | select(.app.slug == "github-actions") | .conclusion // "running"] | unique | join(" ")')" = success ] ||
        refuse "the check $check has not passed on $GITHUB_SHA"
    done
  fi
  echo "Next for $VERSION: $next" | tee -a "$GITHUB_STEP_SUMMARY"
  echo "next=$next" >> "$GITHUB_OUTPUT"
}

release() {
  local file=$1 drafts sha256 notes id author
  sha256=$(sha256sum "$file" | cut -d' ' -f1)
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
      printf '\nSHA-256 of `%s`: `%s`\n' "$(basename "$file")" "$sha256"
    } > "$notes"
    # Makes a draft, uploads the file, and then publishes.
    gh release create "$tag" "$file" --target "$GITHUB_SHA" --title "$tag" --notes-file "$notes"
  fi
  # Also reached by a second run of this job after the release was published.
  [ "$(gh api "repos/$GITHUB_REPOSITORY/commits/$tag" --jq .sha)" = "$GITHUB_SHA" ] || fail "$tag is another commit"
  [ "$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$tag" \
    --jq '"\(.immutable) \(.assets | map(.digest) | join(" "))"')" = "true sha256:$sha256" ] ||
    fail "the release $tag is not immutable or does not hold exactly this file"
  echo "Released $tag with SHA-256 $sha256" | tee -a "$GITHUB_STEP_SUMMARY"
}

package() {
  local folder file integrity published
  folder=$(mktemp -d)
  gh release download "$tag" --dir "$folder" --pattern '*.tgz'
  file=$(echo "$folder"/*.tgz)
  gh attestation verify "$file" --repo "$GITHUB_REPOSITORY" --deny-self-hosted-runners \
    --signer-workflow "$GITHUB_REPOSITORY/.github/workflows/release.yml" \
    --source-digest "$(gh api "repos/$GITHUB_REPOSITORY/commits/$tag" --jq .sha)"
  integrity="sha512-$(openssl dgst -sha512 -binary "$file" | openssl base64 -A)"
  published=$(package_integrity)
  if [ -z "$published" ]; then
    npm publish "$file" "--@94soon:registry=$registry"
    for _ in 1 2 3 4 5 6; do
      published=$(package_integrity)
      [ -z "$published" ] || break
      sleep 10
    done
  fi
  [ "$published" = "$integrity" ] || fail "GitHub Packages has ${published:-nothing}, the release has $integrity"
  echo "$package@$VERSION is on GitHub Packages with $integrity" | tee -a "$GITHUB_STEP_SUMMARY"
}

tag=v$VERSION
"$@"
