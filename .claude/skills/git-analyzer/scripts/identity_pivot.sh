#!/bin/bash
# Identity pivot over a full git-analyzer report.
#
# Usage: identity_pivot.sh REPORT.json IDENTITY
#
# REPORT.json must come from a scan with `--threshold 0 --top 100000000`, so
# it lists every commit. IDENTITY is any part of a name or email; it is
# matched case-insensitively against author name, author email, committer
# name and committer email.
#
# Read-only: reads the report, prints text, touches nothing else.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $(basename "$0") REPORT.json IDENTITY" >&2
  exit 2
fi

report="$1"
needle="$2"
here="$(cd "$(dirname "$0")" && pwd)"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required" >&2
  exit 1
fi
if [ ! -r "$report" ]; then
  echo "cannot read report: $report" >&2
  exit 1
fi

jq -r --arg needle "$needle" -f "$here/identity_pivot.jq" "$report"
