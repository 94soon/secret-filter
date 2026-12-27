#!/usr/bin/env bash
# Runs gitleaks-samples.sh with stand-ins for curl, sha256sum and go: how often it
# starts over when gitleaks fails. Nothing is downloaded.
#
#   bash scripts/gitleaks-samples-test.sh
set -euo pipefail
script=$(realpath "$(dirname "$0")/gitleaks-samples.sh")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export WORK="$work"
failed=0

mkdir -p "$work/bin" "$work/gitleaks/cmd/generate/config/utils"
touch "$work/gitleaks/cmd/generate/config/utils/validate.go"
cat > "$work/bin/curl" << 'CURL'
#!/bin/sh
while [ "$1" != -o ]; do shift; done
tar -czf "$2" -C "$WORK" gitleaks
CURL
printf '#!/bin/sh\n' > "$work/bin/sha256sum"
cat > "$work/bin/go" << 'GO'
#!/bin/sh
echo run >> "$WORK/runs"
runs=$(wc -l < "$WORK/runs")
echo text > "$SAMPLES_DIR/run-$((runs))"
[ "$runs" -gt "$FAILURES" ] || { echo "FTL $MESSAGE regex=x" >&2; exit 1; }
GO
chmod +x "$work"/bin/*

expect() { # pass|fail RUNS FAILURES MESSAGE
  local result=pass runs
  rm -rf "$work/runs" "$work/samples"
  FAILURES=$3 MESSAGE=$4 PATH="$work/bin:$PATH" sh "$script" "$work/samples" > /dev/null 2>&1 || result=fail
  runs=$(($(wc -l < "$work/runs")))
  if [ "$result $runs" != "$1 $2" ]; then
    echo "FAILED: $3 times \"$4\" gave $result after $runs runs instead of $1 after $2"
    failed=1
  fi
}

random="Failed to Validate. True positive was not detected by regex."
expect pass 3 2 "$random"
[ "$(ls "$work/samples")" = run-3 ] || { echo "FAILED: the texts of a failed run are still there"; failed=1; }
expect fail 5 9 "$random"
expect fail 1 9 "another error"

[ "$failed" = 0 ] && echo "The samples start over as expected."
