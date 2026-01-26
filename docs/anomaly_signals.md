# Anomaly Signals

This document describes the anomaly signals implemented in the git-analyzer tool.
**Keep this document updated when adding or modifying signals.**

## Implemented Signals

### size_outlier

Detects commits where size metrics are statistical outliers for the actor.

- **Metrics checked**: additions, deletions, files_changed
- **Trigger**: Value > 2 z-scores above actor's mean (per metric)
- **Weight**: The z-score value itself
- **Notes**: Package manager lockfiles are excluded from size calculations (see ADR-005)

### off_hours

Detects commits made during unusual hours for the actor.

- **Trigger**: UTC hour accounts for ≤5% of actor's commits
- **Requirements**: Actor must have ≥20 commits for signal to fire
- **Weight**: 1.0 standard, 1.5 if hour ratio ≤2%
- **Notes**: Uses UTC hour from author_time

### author_committer_mismatch

Detects commits where author and committer identities differ after alias normalization.

- **Trigger**: Author email ≠ committer email (after alias resolution), and committer is not in CI allowlist
- **Weight**:
  - Base: 1.0
  - +1.0 if author has ≤1 commits (potential impersonation target)
  - +0.5 if committer has 0 commits (unknown committer)
- **CLI flags**: `--ci-allowlist` to specify additional bot emails to filter
- **Notes**: Default CI allowlist includes common bots (GitHub Actions, GitLab CI, etc.)

### first_time_large_change

Detects unusually large changes made within an actor's first N commits.

- **Trigger**: Commit is within actor's first-commit window AND size > 2 z-scores above repo-wide first-commit baseline
- **Weight**: The z-score value
- **CLI flags**: `--first-commit-window` to configure N (default: 3)
- **Notes**: Package manager lockfiles excluded; compares against all actors' first commits, not just the individual

## Planned Signals

### Requiring No Extra Git Data

- **author_committer_time_gap** - Large delta between author_time and committer_time (e.g., > 7 days)
- **binary_heavy** - High ratio of binary files (numstat "-" entries)
- **message_anomaly** - Empty/very short message or suspicious keywords (WIP, tmp, fixup!, squash!)
- **deletion_ratio_spike** - High deletions-to-additions ratio for the actor
- **merge_size_outlier** - Merge commit (parents > 1) with size_outlier signal

### Requiring Minimal Git Log Changes

- **path_sensitivity** - Touches high-risk paths (infra/auth/ci/secrets/etc)
- **extension_anomaly** - Unusual file extensions for the actor
- **directory_scatter** - Unusually high number of top-level directories changed
- **rename_copy_spike** - Mass renames/copies in a single commit

## Explicitly Excluded (Expensive)

- **ownership_mismatch** - Needs ownership map
- **entropy_heavy_changes** - Needs per-path baselines or content inspection
- **gpg_signature_missing** - Needs `git log --show-signature`

## Implementation Details

### Constants (src/signals.rs)

- `MIN_SIZE_ZSCORE`: 2.0 - Minimum z-score to trigger size-based signals
- `MIN_FIRST_COMMIT_ZSCORE`: 2.0 - Minimum z-score for first-time large change
- `OFF_HOURS_RATIO`: 0.05 - Maximum ratio to consider "off hours"
- `MIN_COMMITS_FOR_HOUR_SIGNAL`: 20 - Minimum commits before off_hours can fire

### Package Manager Lockfiles (Ignored for Size Signals)

Changes to these files are excluded from size-based signal calculations:
- package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml
- Cargo.lock, Pipfile.lock, poetry.lock, Gemfile.lock
- composer.lock, go.sum, packages.lock.json, packages-lock.json
