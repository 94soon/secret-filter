#!/usr/bin/env sh
# Every pull request names a Linear ticket (94S-<number>) in its body.
#
#   PR_AUTHOR=... PR_BODY=... sh .github/scripts/pr-ticket.sh
#
# The Dependabot exemption uses the author GitHub reports, never the body.
set -eu
export LC_ALL=C

if [ "$PR_AUTHOR" = "dependabot[bot]" ]; then
  echo "Dependabot PR: no ticket needed."
  exit 0
fi

# No letter or digit right before 94S, and a digit after the dash.
if printf '%s\n' "$PR_BODY" | grep -Eiq '(^|[^[:alnum:]])94S-[0-9]'; then
  echo "PR body names a 94S ticket."
  exit 0
fi
echo "::error::The PR body needs a Linear ticket number such as 94S-123. Add 'Fixes 94S-123' (closes the ticket on merge) or 'Refs 94S-123' / 'Part of 94S-123' (links it without closing). Outside contributors: a maintainer creates the ticket and edits this PR body; the check re-runs when the body changes."
exit 1
