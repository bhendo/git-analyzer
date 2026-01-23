# Anomaly Signals Roadmap

This document lists the non-expensive anomaly signals we plan to implement.
Each entry is intended to be small and self-contained so we can ship them
one at a time.

## Existing Signals

- size_outlier: per-actor z-score on additions, deletions, files changed.
- off_hours: per-actor UTC hour histogram ratio <= 0.05 with >= 20 commits.

## Planned Signals (No Extra Git Data)

- first_time_actor
  - Description: Author has fewer than N prior commits in scan window.
  - Data: per-actor commit count (already tracked via baselines).
  - Scoring: fixed weight; optionally increase if commit size is above baseline.
- author_committer_mismatch
  - Description: Author and committer identities differ after canonicalization.
  - Data: author/committer emails already in commit record.
  - Scoring: weight higher if mismatch is rare for that actor.
- author_committer_time_gap
  - Description: Large delta between author_time and committer_time.
  - Data: author_time/committer_time already available.
  - Scoring: threshold-based (e.g., > 7 days) or actor baseline z-score.
- binary_heavy
  - Description: High ratio of binary files (numstat "-" entries).
  - Data: file stats already include None for binary changes.
  - Scoring: ratio-based; increase with total file count.
- message_anomaly
  - Description: Empty/very short message or suspicious keywords (WIP, tmp, fixup!, squash!, revert).
  - Data: commit message already available.
  - Scoring: small fixed weight; avoid penalizing conventional "revert" if desired.
- deletion_ratio_spike
  - Description: High deletions-to-additions ratio for the actor.
  - Data: additions/deletions already available.
  - Scoring: ratio threshold or z-score against per-actor history.
- merge_size_outlier
  - Description: Merge commit (parents > 1) with size_outlier signal.
  - Data: parents already available.
  - Scoring: add bonus weight when merge + size_outlier triggered.

## Planned Signals (Minimal Git Log Changes)

- path_sensitivity
  - Description: Touches high-risk paths (infra/auth/ci/secrets/etc).
  - Data: file paths already collected.
  - Scoring: fixed weight per sensitive path group hit.
- extension_anomaly
  - Description: Unusual file extensions for the actor.
  - Data: file paths already collected.
  - Scoring: compare extension distribution to actor baseline.
- directory_scatter
  - Description: Unusually high number of top-level directories changed.
  - Data: file paths already collected.
  - Scoring: z-score against per-actor baseline.
- rename_copy_spike
  - Description: Mass renames/copies in a single commit.
  - Data: requires `git log --name-status` and parsing R/C entries.
  - Scoring: threshold on rename/copy count.

## Explicitly Excluded (Expensive)

- ownership_mismatch (needs ownership map)
- entropy_heavy_changes (needs per-path baselines or content inspection)
- gpg_signature_missing (needs `git log --show-signature`)
