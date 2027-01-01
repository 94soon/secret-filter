#!/usr/bin/env sh
# Installs a packed TypeScript package into an empty project, once with Bun and
# once with npm, and uses it in Bun and in Node. Run it on the machine that built
# the package: it fails when a file names a folder of this machine.
#
#   sh scripts/test-package.sh FILE.tgz
set -eu
repository=$(cd "$(dirname "$0")/.." && pwd)
file=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/use.mjs" << 'JS'
import assert from "node:assert/strict";
import { Filter } from "@94soon/secret-filter";
import { fake } from "@94soon/secret-filter/fake";

const { text, value } = fake("url-login");
const filter = new Filter();
const found = filter.find(text);
assert.equal(found.length, 1);
assert.equal(filter.mask(text, found, () => "***"), text.replace(value, "***"));
assert.equal(Filter.judgeFileName("tls/server.pem").id, "pem");
JS

for tools in "bun bun" "npm node"; do
  mkdir "$work/${tools% *}"
  cd "$work/${tools% *}"
  echo '{ "private": true }' > package.json
  "${tools% *}" install "$file"
  cp ../use.mjs .
  "${tools#* }" use.mjs
  for text in LICENSE THIRD_PARTY_NOTICES rule-file-examples.json; do
    [ -s "node_modules/@94soon/secret-filter/dist/$text" ]
  done
  if grep -rlF -e "$HOME" -e "$repository" -e "${CARGO_HOME:-$HOME/.cargo}" "node_modules/@94soon/secret-filter/"; then
    echo "The files above name a folder of this machine." >&2
    exit 1
  fi
  echo "Works after ${tools% *} install, in ${tools#* }."
done
