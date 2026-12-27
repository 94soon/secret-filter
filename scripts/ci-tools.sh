#!/usr/bin/env sh
# Downloads the pinned releases of gitleaks and Bun for Linux on x64.
#
#   sh scripts/ci-tools.sh FOLDER
set -eu
mkdir -p "$1"
cd "$1"

curl -fsSL https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz -o gitleaks.tar.gz
curl -fsSL https://github.com/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip -o bun.zip
sha256sum -c - << 'SUMS'
551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb  gitleaks.tar.gz
bf8ccbfb2b0b80159e0f9a6d15c55317add8077534dbc6130a3edb52fccb395c  bun.zip
SUMS
tar -xzf gitleaks.tar.gz gitleaks
unzip -qj bun.zip bun-linux-x64/bun
