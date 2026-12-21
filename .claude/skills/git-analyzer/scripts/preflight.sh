#!/bin/bash
# Read-only facts about a repository, gathered before scanning it.
#
# Usage: preflight.sh REPO [IDENTITY]
#
# Prints commit and merge counts, how many commits carry a signature, whether
# the clone is complete, and how long one pass with merge diffs takes. With
# IDENTITY (any part of a name or email) it also counts the commits that name
# that identity as author or committer and how many of those are signed.
#
# Runs only git commands that read. The merge-diff timing makes git write
# temporary objects under .git/objects and remove them again, which is why
# scans belong on a clone and not on an evidence original.
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $(basename "$0") REPO [IDENTITY]" >&2
  exit 2
fi

repo="$1"
needle="${2:-}"

g() { git -C "$repo" "$@"; }

if ! g rev-parse --git-dir >/dev/null 2>&1; then
  echo "not a git repository: $repo" >&2
  exit 1
fi

count_signed() {
  # Reads commit ids on stdin; counts those whose raw object has a gpgsig header.
  g cat-file --batch | grep -c -E '^gpgsig(-sha256)? ' || true
}

echo "git version:            $(git --version | awk '{print $3}')  (merge diffs need 2.36 or newer)"
echo "shallow clone:          $(g rev-parse --is-shallow-repository)  (true means history is cut off; baselines will be wrong)"
echo "refs:                   $(g for-each-ref | wc -l | tr -d ' ')"

# A mailmap makes git display other names and emails than the commits store.
mailmap="absent"
top="$(g rev-parse --show-toplevel 2>/dev/null || true)"
if [ -n "$top" ] && [ -e "$top/.mailmap" ]; then mailmap="present in the working tree"; fi
if g cat-file -e HEAD:.mailmap 2>/dev/null; then mailmap="present (committed)"; fi
if [ -n "$(g config --get mailmap.file || true)$(g config --get mailmap.blob || true)" ]; then mailmap="present (set in git config)"; fi
echo "mailmap:                $mailmap  (if present, git log and git show rewrite identities unless given --no-mailmap)"

total="$(g rev-list --all --count)"
merges="$(g rev-list --all --merges --count)"
signed="$(g rev-list --all | count_signed)"
many_parents="$(g rev-list --all --min-parents=3 --count)"
echo "commits on all refs:    $total"
echo "merge commits:          $merges"
echo "  with 3+ parents:      $many_parents  (git cannot show what these merges changed themselves; read them by hand)"
echo "commits with signature: $signed  (presence only, not verified)"

if [ -n "$needle" ]; then
  # Tab-separated: id, author name, author email, committer name, committer email.
  matches="$(g log --all --format='%H%x09%an%x09%ae%x09%cn%x09%ce' | grep -i -F -- "$needle" || true)"
  if [ -z "$matches" ]; then
    echo "identity \"$needle\":     no commit names it as author or committer"
  else
    matched="$(printf '%s\n' "$matches" | wc -l | tr -d ' ')"
    matched_signed="$(printf '%s\n' "$matches" | cut -f1 | count_signed)"
    echo "identity \"$needle\":"
    echo "  commits naming it:    $matched"
    echo "  of those, signed:     $matched_signed"
    if [ "$matched_signed" -eq 0 ]; then
      echo "  note: this identity never signs, so unsigned_commit_anomaly cannot fire for it"
    fi
  fi
fi

objects="$(g rev-parse --path-format=absolute --git-common-dir)/objects"
if [ ! -w "$objects" ]; then
  echo "merge diffs:            object store is not writable; scan with --no-merge-diff"
  exit 0
fi

start="$(date +%s)"
if g -c core.quotePath=false log --all --numstat -M --diff-merges=remerge --format=%H >/dev/null 2>&1; then
  elapsed=$(( $(date +%s) - start ))
  echo "one merge-diff pass:    ${elapsed}s  (a scan makes two passes; use --no-merge-diff if this is too slow)"
else
  echo "merge diffs:            git log --diff-merges=remerge failed here; scan with --no-merge-diff"
fi
