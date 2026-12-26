#!/usr/bin/env sh
# Builds the TypeScript package into dist/, with the license texts that have to
# travel with it.
set -eu
cd "$(dirname "$0")"

cargo build --release --locked --target wasm32-unknown-unknown -p secret-filter-wasm
target=$(cargo metadata --format-version 1 --no-deps | sed 's/.*"target_directory":"\([^"]*\)".*/\1/')

rm -rf dist
bun x tsc -p tsconfig.build.json
cp "$target/wasm32-unknown-unknown/release/secret_filter_wasm.wasm" dist/secret_filter.wasm
cp ../LICENSE ../THIRD_PARTY_NOTICES dist/
