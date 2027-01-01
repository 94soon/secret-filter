#!/usr/bin/env bash
# Runs release.sh through the states a release can be in, with stand-ins for curl,
# gh, git and npm. Nothing leaves this machine.
#
#   bash .github/scripts/release-test.sh [SCRIPT]
set -euo pipefail
script=$(realpath "${1:-"$(dirname "$0")/release.sh"}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/repository/wasm" "$work/repository/python" "$work/python"

# What is published is kept in files of $STATE: in `release` the npm package of the
# release, and in `python` its other files.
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
case "$*" in
  *"/check-runs "*) answer "{\"check_runs\":[{\"app\":{\"slug\":\"github-actions\"},\"conclusion\":$(cat "$STATE/checks")}]}" "$@" ;;
  *"/contents/.github?ref=main "*) answer "[{\"name\":\"workflows\",\"sha\":\"$(cat "$STATE/workflows")\"}]" "$@" ;;
  *"/contents/Cargo.toml?ref=main")echo "version = \"$(cat "$STATE/main")\"" ;;
  *"/commits/tags/v"*) answer "{\"sha\":\"$(cat "$STATE/tag")\"}" "$@" ;;
  *"/commits/v"*) answer '{"sha":"a branch with the name of the tag"}' "$@" ;;
  *"/releases/tags/v"*)
    [ -f "$STATE/release" ] || missing
    assets=$(sha256sum "$STATE/release" "$STATE"/python/* | sed 's/ .*//; s/.*/{"digest":"sha256:&"},/')
    [ -f "$STATE/extra" ] || assets=${assets%,}
    answer "{\"immutable\":$([ -f "$STATE/mutable" ] && echo false || echo true),
      \"assets\":[$assets $([ ! -f "$STATE/extra" ] || echo '{"digest":"sha256:0"}')]}" "$@" ;;
  "api --paginate "*) answer "[$(cat "$STATE/draft" 2> /dev/null || cat "$STATE/newer" 2> /dev/null)]" "$@" ;;
  "api -X DELETE "*) rm "$STATE/draft" ;;
  "release create "*)
    [ ! -f "$STATE/create-fails" ] || stop "the upload was cut off"
    cp "$4" "$STATE/release"
    mkdir "$STATE/python"
    shift 4
    while [ "$1" != --target ]; do cp "$1" "$STATE/python"; shift; done
    echo "$2" > "$STATE/tag" ;;
  "release download "*)
    [ ! -f "$STATE/download-fails" ] || stop "HTTP 502"
    while [ "$1" != --dir ]; do shift; done
    cp "$STATE"/python/* "$2"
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
cat > "$work/bin/curl" << 'CURL'
#!/usr/bin/env bash
# The JSON of PyPI for the files in $STATE/pypi: curl -sS -o FILE -w FORMAT URL
[ ! -f "$STATE/pypi-fails" ] || { printf 503; exit; }
[ -d "$STATE/pypi" ] || { printf 404; exit; }
(cd "$STATE/pypi" && sha256sum -- *) |
  jq -R 'split("  ") | {filename: .[1], digests: {sha256: .[0]}}' | jq -s '{urls: .}' > "$3"
printf 200
CURL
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
[ ! -d "$STATE/pypi-later" ] || mv "$STATE/pypi-later" "$STATE/pypi"
SLEEP
chmod +x "$work"/bin/*

cd "$work/repository"
echo 'version = "0.1.0"' > Cargo.toml
echo '{ "version": "0.1.0" }' > wasm/package.json
echo 'version = "0.1.0"' > python/pyproject.toml
printf '# Changelog\n\n## Unreleased\n\n## 0.1.0\n\n- First.\n\n## 0.0.9\n' > CHANGELOG.md
file=$work/94soon-secret-filter-0.1.0.tgz
echo "the package" > "$file"
wheel=secret_filter-0.1.0-cp311-abi3-any.whl
source=secret_filter-0.1.0.tar.gz
echo "the wheel" > "$work/python/$wheel"
echo "the source" > "$work/python/$source"
files=("$file" "$work"/python/*)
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
  [ ! -f "$STATE/release" ] || cp -R "$work/python" "$STATE/python"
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
expect pass "Released v0.1.0" release "${files[@]}"
expect pass "$packages has taken" publish "$packages"
expect pass next=publish plan
expect pass "$npm has taken" publish "$npm"
expect pass next=publish plan
expect pass "missing=$wheel $source" pypi "$work/upload"
cp -R "$work/upload" "$STATE/pypi"
expect pass "PyPI serves the files of v0.1.0" verify_pypi
diff -r "$work/python" "$STATE/pypi" || wrong "PyPI holds other files"
for copy in release package npm; do cmp "$file" "$STATE/$copy" || wrong "$copy holds another file"; done
[ "$(cat "$STATE/npm-latest")" = 0.1.0 ] || wrong "the version is not the latest"
expect fail "0.1.0 is published already" plan
DRY_RUN=true expect pass next=build plan
echo other > "$STATE/npm"
expect fail "different files" plan
touch "$STATE/download-fails"
expect fail "cannot download the files of v0.1.0" plan

state "only a part of the files is on PyPI" tag=commit-1 "release=the package" "npm=the package" "package=the package"
mkdir "$STATE/pypi"
cp "$work/python/$wheel" "$STATE/pypi"
expect pass next=publish plan
rm -r "$work/upload"
expect pass "missing=$source" pypi "$work/upload"
[ "$(ls "$work/upload")" = "$source" ] || wrong "other files would be uploaded: $(ls "$work/upload")"
expect fail "does not serve these files yet" verify_pypi
cp -R "$work/python" "$STATE/pypi-later"
rm -r "$STATE/pypi"
expect pass "PyPI serves the files" verify_pypi
expect fail "0.1.0 is published already" plan
rm -r "$work/upload"
expect pass "Not on PyPI yet: nothing" pypi "$work/upload"
[ -z "$(ls "$work/upload")" ] || wrong "a file would be uploaded twice"

state "PyPI has another file" tag=commit-1 "release=the package" "npm=the package" "package=the package"
mkdir "$STATE/pypi"
echo other > "$STATE/pypi/$wheel"
for command in plan "pypi $work/upload" verify_pypi; do
  # shellcheck disable=SC2086
  expect fail "PyPI has files that the release v0.1.0 does not have" $command
done

state "the Python files were built on another branch" tag=commit-1 "release=the package" built-ref=refs/heads/other
expect fail "attested for another branch" pypi "$work/upload"
[ -z "$(ls "$work/upload")" ] || wrong "a file would be uploaded"

state "PyPI cannot be read" pypi-fails=
expect fail "cannot read secret-filter on PyPI: 503" plan

state "a version on PyPI without a release"
cp -R "$work/python" "$STATE/pypi"
expect fail "without a release" plan

state "a draft of the workflow is left" 'draft={"id":7,"draft":true,"tag_name":"v0.1.0","author":{"login":"github-actions[bot]"}}'
expect pass "Released v0.1.0" release "${files[@]}"
[ ! -f "$STATE/draft" ] || wrong "the draft is still there"

state "a person has a draft" 'draft={"id":7,"draft":true,"tag_name":"v0.1.0","author":{"login":"somebody"}}'
expect fail "somebody has a draft" release "${files[@]}"
nothing_published

state "the release cannot be made" create-fails=
expect fail "the upload was cut off" release "${files[@]}"
nothing_published
expect pass next=build plan

state "only the release is there" publish-fails=
expect pass "Released v0.1.0" release "${files[@]}"
expect fail "npm error 503" publish "$npm"
rm "$STATE/publish-fails"
echo 0.2.0 > "$STATE/main"
expect pass "Released v0.1.0" release "${files[@]}"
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
expect fail "exactly these files" release "${files[@]}"

state "the release can be changed" tag=commit-1 "release=the package" mutable=
expect fail "not immutable" release "${files[@]}"
expect pass next=publish plan
expect fail "not immutable" publish "$npm"
[ ! -f "$STATE/npm" ] || wrong "npm has the version"

state "the release has one more file" tag=commit-1 "release=the package" extra=
expect fail "exactly these files" publish "$npm"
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
expect fail "main does not have the version" release "${files[@]}"
nothing_published

state "main has other workflow files" workflows=workflows-2
expect fail "start Release on main by hand with the version 0.1.0" plan
expect fail "start Release on main by hand with the version 0.1.0" release "${files[@]}"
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
echo 'version = "0.0.9"' > python/pyproject.toml
expect fail "pyproject.toml has another version" plan
echo 'version = "0.1.0"' > python/pyproject.toml
printf '## Unreleased\n\n## 0.1.0\n\n## 0.0.9\n\n- First.\n' > CHANGELOG.md
expect fail "CHANGELOG.md has no text" plan
printf '## Unreleased\n\n### Other\n\n- Second.\n\n## 0.1.0\n\n- First.\n' > CHANGELOG.md
expect fail "main has unreleased entries" plan

state "the tags cannot be read" git-fails=
expect fail "cannot read the tags" plan

state "the registry cannot be read" registry-fails=
expect fail "E403" plan

[ "$failed" = 0 ] && echo "All states end as expected."
