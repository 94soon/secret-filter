#!/usr/bin/env sh
# Installs a wheel or the source package for Python into an empty environment and
# tests it there. PYTHON can name the Python to use.
#
#   sh scripts/test-python-package.sh FILE
set -eu
repository=$(cd "$(dirname "$0")/.." && pwd)
file=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cd "$repository"
# They make the fake secrets.
cargo build --release --locked -p secret-filter-tools
"${PYTHON:-python3}" -m venv "$work"
"$work/bin/pip" install "$file"
"$work/bin/python" python/tests/test_secret_filter.py
