#!/usr/bin/env sh
# Lets the source of the pinned gitleaks release write the example texts of its
# rules into a new folder. The values are random and differ from run to run.
#
#   sh scripts/gitleaks-samples.sh FOLDER      (needs go and curl)
set -eu

version=8.30.1
sha256=e90fb266d75837e75894c778bf594ab8e2787f12dce5a62651f21b893eaf9abb

repository=$(cd "$(dirname "$0")/.." && pwd)
mkdir "$1"
SAMPLES_DIR=$(cd "$1" && pwd)
export SAMPLES_DIR
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsSL "https://github.com/gitleaks/gitleaks/archive/refs/tags/v$version.tar.gz" -o "$work/source.tar.gz"
if command -v sha256sum > /dev/null; then sum=sha256sum; else sum="shasum -a 256"; fi
echo "$sha256  $work/source.tar.gz" | $sum -c - > /dev/null
mkdir "$work/source"
tar -xzf "$work/source.tar.gz" -C "$work/source" --strip-components 1

# samples.go takes the place of the two functions and calls the original ones.
utils="$work/source/cmd/generate/config/utils"
sed -e 's/^func Validate(/func validate(/' -e 's/^func ValidateWithPaths(/func validateWithPaths(/' \
  "$utils/validate.go" > "$work/validate.go"
mv "$work/validate.go" "$utils/validate.go"
cp "$repository/tools/gitleaks-samples/samples.go" "$utils/samples.go"

cd "$work/source/cmd/generate/config"
# Now and then a random value does not match the rule it was made for.
tries=5
until go run . "$work/generated.toml" > /dev/null 2> "$work/errors"; do
  cat "$work/errors" >&2
  tries=$((tries - 1))
  [ "$tries" -gt 0 ] && grep -q "True positive was not detected by regex" "$work/errors" || exit 1
  rm -rf "$SAMPLES_DIR"
  mkdir "$SAMPLES_DIR"
done
echo "$SAMPLES_DIR: $(find "$SAMPLES_DIR" -type f | wc -l) texts"
