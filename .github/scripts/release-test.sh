#!/usr/bin/env bash
# Runs release.sh through the states a release can be in, with stand-ins for gh,
# git and npm. Nothing leaves this machine.
#
#   bash .github/scripts/release-test.sh [SCRIPT]
set -euo pipefail
script=$(realpath "${1:-"$(dirname "$0")/release.sh"}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/repository" "$work/repository/wasm"

# What is published is kept in files of $STATE.
cat > "$work/bin/gh" << 'GH'
#!/usr/bin/env bash
set -euo pipefail
answer() { # JSON [ARG...]: applies the filter behind --jq
  local json=$1 filter=.
  shift
  while [ $# -gt 0 ]; do
    case $1 in --jq) filter=$2 ;; --silent) exit 0 ;; esac
    shift
  done
  jq -r "$filter" <<< "$json"
}
missing() { stop "HTTP 404"; }
stop() { echo "$1" >&2; exit 1; }
sha256() { sha256sum "$1" | cut -d' ' -f1; }
case "$*" in
  *"/check-runs "*) answer "{\"check_runs\":[{\"app\":{\"slug\":\"github-actions\"},\"conclusion\":$(cat "$STATE/checks")}]}" "$@" ;;
  *"/contents/.github?ref=main "*) answer "[{\"name\":\"workflows\",\"sha\":\"$(cat "$STATE/workflows")\"}]" "$@" ;;
  *"/contents/Cargo.toml?ref=main")echo "version = \"$(cat "$STATE/main")\"" ;;
  *"/commits/tags/v"*) answer "{\"sha\":\"$(cat "$STATE/tag")\"}" "$@" ;;
  *"/commits/v"*) answer '{"sha":"a branch with the name of the tag"}' "$@" ;;
  *"/releases/tags/v"*)
    [ -f "$STATE/release" ] || missing
    answer "{\"immutable\":$([ -f "$STATE/mutable" ] && echo false || echo true),
      \"assets\":[{\"digest\":\"sha256:$(sha256 "$STATE/release")\"}$([ ! -f "$STATE/extra" ] || echo ',{"digest":"sha256:0"}')]}" "$@" ;;
  "api --paginate "*) answer "[$([ ! -f "$STATE/draft" ] || cat "$STATE/draft")]" "$@" ;;
  "api -X DELETE "*) rm "$STATE/draft" ;;
  "release create "*)
    [ ! -f "$STATE/create-fails" ] || stop "the upload was cut off"
    cp "$4" "$STATE/release"
    while [ "$1" != --target ]; do shift; done
    echo "$2" > "$STATE/tag" ;;
  "release download "*)
    [ ! -f "$STATE/download-fails" ] || stop "HTTP 502"
    while [ "$1" != --dir ]; do shift; done
    cp "$STATE/release" "$2/94soon-secret-filter-$VERSION.tgz" ;;
  "attestation verify "*)
    while [ $# -gt 0 ]; do
      case $1 in
        --source-ref) [ "$2" = "$(cat "$STATE/built-ref")" ] || stop "attested for another branch" ;;
        --source-digest) [ "$2" = "$(cat "$STATE/tag")" ] || stop "attested for another commit" ;;
      esac
      shift
    done ;;
  *) echo "unexpected: gh $*" >&2; exit 9 ;;
esac
GH
cat > "$work/bin/git" << 'GIT'
#!/usr/bin/env bash
[ ! -f "$STATE/git-fails" ] || exit 128
[ "$1" != rev-parse ] || { echo workflows-1; exit; }
[ -f "$STATE/tag" ] || exit 2
GIT
cat > "$work/bin/npm" << 'NPM'
#!/usr/bin/env bash
error() { echo "{\"error\":{\"code\":\"$1\"}}"; exit 1; }
case "$1 $2 $3" in
  "view "*" dist.integrity") file=package ;;
  "view "*" dist-tags.latest") file=latest ;;
  "publish "*)
    [ ! -f "$STATE/publish-fails" ] || { echo "npm error 503" >&2; exit 1; }
    echo "sha512-$(openssl dgst -sha512 -binary "$2" | openssl base64 -A)" > "$STATE/package"
    # Without --tag, npm moves the tag latest.
    case "$*" in *"--tag previous"*) ;; *) echo "$VERSION" > "$STATE/latest" ;; esac
    exit ;;
esac
[ ! -f "$STATE/registry-fails" ] || error E403
[ -f "$STATE/$file" ] || error E404
jq -R . "$STATE/$file"
NPM
cat > "$work/bin/sleep" << 'SLEEP'
#!/bin/sh
[ ! -f "$STATE/checks-later" ] || mv "$STATE/checks-later" "$STATE/checks"
SLEEP
chmod +x "$work"/bin/*

cd "$work/repository"
echo 'version = "0.1.0"' > Cargo.toml
echo '{ "version": "0.1.0" }' > wasm/package.json
printf '# Changelog\n\n## 0.1.0\n\n- First.\n\n## 0.0.9\n' > CHANGELOG.md
file=$work/94soon-secret-filter-0.1.0.tgz
echo "the package" > "$file"

export PATH="$work/bin:$PATH" STATE="$work/state"
export GITHUB_REPOSITORY=94soon/secret-filter GITHUB_SHA=commit-1 GITHUB_REF=refs/heads/main VERSION=0.1.0
export GITHUB_OUTPUT="$work/output" GITHUB_STEP_SUMMARY=/dev/null
failed=0

state() { # NAME [FILE=TEXT...]
  name=$1
  shift
  rm -rf "$STATE"
  mkdir "$STATE"
  echo '"success"' > "$STATE/checks"
  echo 0.1.0 > "$STATE/main"
  echo workflows-1 > "$STATE/workflows"
  echo refs/heads/main > "$STATE/built-ref"
  for item in "$@"; do echo "${item#*=}" > "$STATE/${item%%=*}"; done
}
wrong() { echo "FAILED: $name: $1"; failed=1; }
expect() { # pass|fail TEXT COMMAND [ARG...]
  local result=pass output
  : > "$GITHUB_OUTPUT"
  output=$(bash "$script" "${@:3}" 2>&1 && cat "$GITHUB_OUTPUT") || result=fail
  [[ $result = "$1" && $output = *"$2"* ]] || wrong "$3 gave $result instead of $1 with \"$2\": $output"
}
nothing_published() { [ ! -f "$STATE/release" ] && [ ! -f "$STATE/package" ] || wrong "something was published"; }
no_package() { [ ! -f "$STATE/package" ] || wrong "GitHub Packages has the version"; }

state "nothing is published"
expect pass next=build plan
expect pass "Released v0.1.0" release "$file"
expect pass "is on GitHub Packages" package
cmp "$file" "$STATE/release" || wrong "the release holds another file"
[ "$(cat "$STATE/latest")" = 0.1.0 ] || wrong "the version is not the latest"
expect fail "0.1.0 is published already" plan
DRY_RUN=true expect pass next=build plan
echo "sha512-other" > "$STATE/package"
expect fail "different files" plan
touch "$STATE/download-fails"
expect fail "cannot download the file of v0.1.0" plan

state "a draft of the workflow is left" 'draft={"id":7,"draft":true,"tag_name":"v0.1.0","author":{"login":"github-actions[bot]"}}'
expect pass "Released v0.1.0" release "$file"
[ ! -f "$STATE/draft" ] || wrong "the draft is still there"

state "a person has a draft" 'draft={"id":7,"draft":true,"tag_name":"v0.1.0","author":{"login":"somebody"}}'
expect fail "somebody has a draft" release "$file"
nothing_published

state "the release cannot be made" create-fails=
expect fail "the upload was cut off" release "$file"
nothing_published
expect pass next=build plan

state "only the release is there" publish-fails=
expect pass "Released v0.1.0" release "$file"
expect fail "npm error 503" package
rm "$STATE/publish-fails"
echo 0.2.0 > "$STATE/main"
expect pass "Released v0.1.0" release "$file"
GITHUB_SHA=commit-2 expect pass next=package plan
GITHUB_REF=refs/heads/other expect fail "not main" plan
expect pass "is on GitHub Packages" package

state "the release holds another file" tag=commit-1 release=other
expect fail "exactly this file" release "$file"

state "the release can be changed" tag=commit-1 "release=the package" mutable=
expect fail "not immutable" release "$file"
expect pass next=package plan
expect fail "not immutable" package
no_package

state "the release has one more file" tag=commit-1 "release=the package" extra=
expect fail "exactly this file" package
no_package

state "the file was built on another branch" tag=commit-1 "release=the package" built-ref=refs/heads/other
expect fail "attested for another branch" package
no_package

state "GitHub Packages has another file" tag=commit-1 "release=the package" package=sha512-other
expect fail "GitHub Packages has sha512-other" package

state "a newer version is on GitHub Packages" tag=commit-1 "release=the package" latest=0.10.0
expect pass "is on GitHub Packages" package
[ "$(cat "$STATE/latest")" = 0.10.0 ] || wrong "the old version became the latest"

state "a tag without a release" tag=commit-1
expect fail "without a release" plan

state "a package without a release" package=sha512-other
expect fail "without a release" plan

state "main has the next version" main=0.2.0
expect fail "main does not have the version" plan
expect fail "main does not have the version" release "$file"
nothing_published

state "main has other workflow files" workflows=workflows-2
expect fail "start Release on main by hand with the version 0.1.0" plan
expect fail "start Release on main by hand with the version 0.1.0" release "$file"
nothing_published

state "the checks" 'checks="failure"'
expect fail "CI has not passed" plan
echo null > "$STATE/checks"
expect fail "CI has not passed" plan
DRY_RUN=true expect pass "would stop here" plan
echo '"success"' > "$STATE/checks-later"
expect pass next=build plan

state "the version"
GITHUB_REF=refs/heads/other expect fail "not main" plan
VERSION=v0.1.0 expect fail "not a version" plan
VERSION='0.1.0;id' expect fail "not a version" plan
VERSION=0.0.9 expect fail "Cargo.toml has another version" plan
echo '{ "version": "0.0.9" }' > wasm/package.json
expect fail "package.json has another version" plan
echo '{ "version": "0.1.0" }' > wasm/package.json
printf '## 0.1.0\n\n## 0.0.9\n\n- First.\n' > CHANGELOG.md
expect fail "CHANGELOG.md has no text" plan

state "the tags cannot be read" git-fails=
expect fail "cannot read the tags" plan

state "the registry cannot be read" registry-fails=
expect fail "E403" plan

[ "$failed" = 0 ] && echo "All states end as expected."
