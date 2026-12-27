#!/usr/bin/env sh
# Builds the TypeScript package into dist/, with the license texts that have to
# travel with it.
set -eu
cd "$(dirname "$0")"

# The names of source files stay in the program. They must not name a folder of
# the machine that builds it. The flags are separated by the byte 0x1f, so a
# folder can have a space in its name.
CARGO_ENCODED_RUSTFLAGS=$(printf '%s\037%s\037%s' \
  "--remap-path-prefix=$(cd .. && pwd)=/secret-filter" \
  "--remap-path-prefix=$(rustc --print sysroot)=/rust" \
  "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo")
export CARGO_ENCODED_RUSTFLAGS
# One after the other: together, they would share the features of their
# dependencies, and the program for products would change with the one for tests.
cargo build --release --locked --target wasm32-unknown-unknown -p secret-filter-wasm
cargo build --release --locked --target wasm32-unknown-unknown -p secret-filter-fake-wasm
target=$(cargo metadata --format-version 1 --no-deps | sed 's/.*"target_directory":"\([^"]*\)".*/\1/')

rm -rf dist
bun x tsc -p tsconfig.build.json
cp "$target/wasm32-unknown-unknown/release/secret_filter_wasm.wasm" dist/secret_filter.wasm
cp "$target/wasm32-unknown-unknown/release/secret_filter_fake_wasm.wasm" dist/fake.wasm
cp ../LICENSE ../THIRD_PARTY_NOTICES dist/
# Node has no reader for TOML.
bun -e 'console.log(JSON.stringify(Bun.TOML.parse(await Bun.stdin.text()), null, 2))' \
  < ../rule-files/examples.toml > dist/rule-file-examples.json
