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
  "api --paginate "*) answer "[$(cat "$STATE/draft" 2> /dev/null || cat "$STATE/newer" 2> /dev/null)]" "$@" ;;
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
# The file that a registry holds. Its tag latest is in a second one.
case "$*" in *=https://registry.npmjs.org) file=npm ;; *) file=package ;; esac
case "$1 $2 $3" in
  --version*) cat "$STATE/npm-version"; exit ;;
  "publish "*)
    [ ! -f "$STATE/publish-fails" ] || { echo "npm error 503" >&2; exit 1; }
    [ ! -f "$STATE/$file" ] || { echo "npm error 409 Conflict - Cannot publish over previously staged version" >&2; exit 1; }
    cp "$2" "$STATE/$file"
    # Without --tag, npm moves the tag latest.
    case "$*" in *"--tag previous"*) ;; *) echo "$VERSION" > "$STATE/$file-latest" ;; esac
    exit ;;
  "pack "*)
    [ ! -f "$STATE/review" ] || { echo "npm error code $(cat "$STATE/review")" >&2; exit 1; }
    while [ "$1" != --pack-destination ]; do shift; done
    cp "$STATE/$file" "$2/94soon-secret-filter-$VERSION.tgz"
    exit ;;
esac
[ ! -f "$STATE/registry-fails" ] || error E403
[ -f "$STATE/$file" ] && [ ! -f "$STATE/hidden" ] || error E404
echo "\"sha512-$(openssl dgst -sha512 -binary "$STATE/$file" | openssl base64 -A)\""
NPM
cat > "$work/bin/node" << 'NODE'
#!/bin/sh
cat "$STATE/node-version"
NODE
cat > "$work/bin/sleep" << 'SLEEP'
#!/bin/sh
echo slept >> "$STATE/sleeps"
[ ! -f "$STATE/checks-later" ] || mv "$STATE/checks-later" "$STATE/checks"
[ ! -f "$STATE/short-review" ] || rm -f "$STATE/review"
SLEEP
chmod +x "$work"/bin/*

cd "$work/repository"
echo 'version = "0.1.0"' > Cargo.toml
echo '{ "version": "0.1.0" }' > wasm/package.json
printf '# Changelog\n\n## Unreleased\n\n## 0.1.0\n\n- First.\n\n## 0.0.9\n' > CHANGELOG.md
file=$work/94soon-secret-filter-0.1.0.tgz
echo "the package" > "$file"
npm=https://registry.npmjs.org
packages=https://npm.pkg.github.com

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
nothing_published() { [ ! -f "$STATE/release" ] && [ ! -f "$STATE/npm" ] || wrong "something was published"; }

state "nothing is published"
expect pass next=build plan
expect pass "Released v0.1.0" release "$file"
expect pass "$packages has taken" publish "$packages"
expect pass next=publish plan
expect pass "$npm has taken" publish "$npm"
for copy in release package npm; do cmp "$file" "$STATE/$copy" || wrong "$copy holds another file"; done
[ "$(cat "$STATE/npm-latest")" = 0.1.0 ] || wrong "the version is not the latest"
expect fail "0.1.0 is published already" plan
DRY_RUN=true expect pass next=build plan
echo other > "$STATE/npm"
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
expect fail "npm error 503" publish "$npm"
rm "$STATE/publish-fails"
echo 0.2.0 > "$STATE/main"
expect pass "Released v0.1.0" release "$file"
GITHUB_SHA=commit-2 expect pass next=publish plan
GITHUB_REF=refs/heads/other expect fail "not main" plan
expect pass "$npm has taken" publish "$npm"

state "npm reviews the version" tag=commit-1 "release=the package" "npm=the package" review=ETARGET
touch "$STATE/publish-fails"
expect pass "not verified yet" publish "$npm"
rm "$STATE/publish-fails"
touch "$STATE/hidden"
expect pass "not verified yet" publish "$npm"
expect fail "does not serve it yet (ETARGET)" verify "$npm"
echo EINTEGRITY > "$STATE/review"
rm "$STATE/sleeps"
expect fail "another file than it names" verify "$npm"
[ ! -f "$STATE/sleeps" ] || wrong "verify waited although the file is wrong"
touch "$STATE/short-review"
echo ETARGET > "$STATE/review"
expect pass "$npm serves" verify "$npm"
echo other > "$STATE/npm"
expect fail "serves another file" verify "$npm"

state "the release holds another file" tag=commit-1 release=other
expect fail "exactly this file" release "$file"

state "the release can be changed" tag=commit-1 "release=the package" mutable=
expect fail "not immutable" release "$file"
expect pass next=publish plan
expect fail "not immutable" publish "$npm"
[ ! -f "$STATE/npm" ] || wrong "npm has the version"

state "the release has one more file" tag=commit-1 "release=the package" extra=
expect fail "exactly this file" publish "$npm"
[ ! -f "$STATE/npm" ] || wrong "npm has the version"

state "the file was built on another branch" tag=commit-1 "release=the package" built-ref=refs/heads/other
expect fail "attested for another branch" publish "$npm"
[ ! -f "$STATE/npm" ] || wrong "npm has the version"

state "npm has another file" tag=commit-1 "release=the package" npm=other
expect fail "$npm has sha512-" publish "$npm"

state "a newer release is out that npm does not show yet" tag=commit-1 "release=the package" npm-latest=0.0.9 \
  'newer={"draft":false,"tag_name":"v0.10.0"}'
expect pass "$npm has taken" publish "$npm"
[ "$(cat "$STATE/npm-latest")" = 0.0.9 ] || wrong "the old version became the latest"

state "a tag without a release" tag=commit-1
expect fail "without a release" plan

state "a package without a release" npm=other
expect fail "without a release" plan

state "trusted publishing" npm-version=11.5.1 node-version=v22.14.0
mkdir package
echo '{"name":"@94soon/secret-filter","repository":{"url":"git+https://github.com/94soon/secret-filter.git"}}' > package/package.json
tar -czf "$work/packed.tgz" package
expect pass "can publish @94soon/secret-filter" check "$work/packed.tgz"
GITHUB_REPOSITORY=94soon/other expect fail "another name or repository.url" check "$work/packed.tgz"
echo 11.5.0 > "$STATE/npm-version"
expect fail "too old" check "$work/packed.tgz"
echo 11.5.1 > "$STATE/npm-version"
echo v22.9.0 > "$STATE/node-version"
expect fail "too old" check_versions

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
printf '## Unreleased\n\n## 0.1.0\n\n## 0.0.9\n\n- First.\n' > CHANGELOG.md
expect fail "CHANGELOG.md has no text" plan
printf '## Unreleased\n\n### Other\n\n- Second.\n\n## 0.1.0\n\n- First.\n' > CHANGELOG.md
expect fail "main has unreleased entries" plan

state "the tags cannot be read" git-fails=
expect fail "cannot read the tags" plan

state "the registry cannot be read" registry-fails=
expect fail "E403" plan

[ "$failed" = 0 ] && echo "All states end as expected."
