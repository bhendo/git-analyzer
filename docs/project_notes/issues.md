# Issues/Work Log Template

This file demonstrates the format for logging work completed on tickets. Keep it simple - just enough to remember what was done. Full details live in Jira/GitHub.

## Format

Each entry should include:

- Date (YYYY-MM-DD)
- Ticket ID
- Brief description (1-2 lines)
- URL to ticket (if available)
- Status (optional: completed, in-progress, blocked)

Use bullet lists for simplicity. This is NOT a replacement for your ticket system - it's a quick reference log.

## Planned Work

### PERF-001: Single-Pass Streaming with Delayed Scoring

- **Status**: Planned
- **Priority**: Low
- **Description**: Eliminate the second git log pass by buffering early commits and scoring them after baselines stabilize
- **Rationale**: Two-pass scanning doubles runtime for million-commit repositories. This is the primary performance bottleneck.
- **Implementation Details**:
  - Add per-actor commit buffer (configurable size, default 50 commits)
  - During streaming:
    - Always update baselines for every commit
    - If actor has < N commits: store commit in buffer (lightweight struct with scoring-relevant fields)
    - If actor has >= N commits: score immediately against current baseline
  - After stream completes:
    - Iterate buffered commits per actor
    - Score each against the actor's final baseline
    - Merge into top-N suspicious list
  - Buffer struct should be minimal: SHA, timestamp, additions, deletions, files count, message length
  - Add `--buffer-size` CLI flag to tune memory vs. baseline accuracy trade-off
- **Memory Impact**: ~200 bytes per buffered commit × 50 commits × number of actors. For 10K actors = ~100MB buffer overhead.
- **Related**: ADR-003

### SIG-013: Deletion Ratio Spike

- **Status**: Planned
- **Priority**: Medium
- **Description**: Detect high deletions-to-additions ratio for the actor
- **Rationale**: Unusual deletion patterns may indicate data exfiltration prep or sabotage
- **Implementation Details**:
  - Track per-actor deletion ratio baseline
  - Trigger on z-score against actor history or absolute threshold
  - Data already available (additions/deletions)
- **Signals to emit**: `deletion_ratio_spike` with ratio, baseline comparison

### SIG-014: Extension Anomaly

- **Status**: Planned
- **Priority**: Medium
- **Description**: Detect unusual file extensions for the actor
- **Rationale**: Actor who normally edits `.js` files suddenly editing `.sh` or `.yml` is notable
- **Implementation Details**:
  - Build per-actor extension distribution during baseline phase
  - Trigger when commit touches extensions actor rarely/never uses
  - Weight based on how unusual the extension is for the actor
- **Signals to emit**: `extension_anomaly` with unusual extensions, actor's typical extensions

### SIG-015: Directory Scatter

- **Status**: Planned
- **Priority**: Medium
- **Description**: Detect unusually high number of top-level directories changed
- **Rationale**: Commits touching many unrelated areas may indicate broad unauthorized changes
- **Implementation Details**:
  - Track per-actor directory scatter baseline (directories per commit)
  - Trigger on z-score against actor baseline
  - File paths already collected
- **Signals to emit**: `directory_scatter` with directory count, actor baseline

### SIG-016: Rename/Copy Spike

- **Status**: Planned
- **Priority**: Low
- **Description**: Detect mass renames or copies in a single commit
- **Rationale**: Can be used to obscure malicious changes among legitimate restructuring
- **Implementation Details**:
  - Requires `git log --name-status` and parsing R/C entries
  - Trigger on threshold rename/copy count
  - Consider: renames that change file extensions more suspicious
- **Signals to emit**: `rename_copy_spike` with rename count, copy count

## Completed Work

### 2026-12-18 - ISSUE-009: Engagement-Readiness Fixes

- **Status**: Completed
- **Description**: Fixed two signals that never fired, a crash, path parsing, and size dominance; added signature data to every reported commit
- **URL**: N/A
- **Notes**:
  - Crash: `truncate_message` cut on a byte index and panicked on multibyte messages; now cuts on a character boundary
  - Parser: unparseable numstat rows are skipped and counted in `stats.unparsed_numstat_lines` instead of aborting the scan
  - Renames: git's `{old => new}` notation is resolved to the destination path
  - Merges: `git log` now runs with `--diff-merges=remerge`, so merge commits show what they introduced; `--no-merge-diff` turns it off
  - `file_ownership_anomaly`: unfamiliar means the actor's first commit in a directory; needs 5 earlier commits; new-contributor bonus removed (weight 1.0-2.0)
  - `size_outlier`: one signal per commit, merges skipped (ADR-008)
  - `off_hours`: hour is now really UTC
  - Signature data: `suspicious[].signature {kind, key}`, `suspicious[].committer_ts`, `stats.signed_commits`, read from raw commit headers and unverified (ADR-009)
  - git is invoked with `-c core.quotePath=false`, `-M`, `--no-show-signature` so output does not depend on user config
  - New `tests/e2e.rs` builds a real repository and runs the binary through both passes
  - Bumped schema_version to "mvp-005"
  - Merges with three or more parents: git's "skipping remerge-diff" notice is no longer counted as an unparsed row; such merges show no files
  - A commit with no signals now reports score `0.0` (an empty float sum printed `-0.0`)
  - `--since` / `--until` help text corrected: they are dates passed to `git log`, and they shrink the baselines
  - Agent skill added in `.claude/skills/git-analyzer/` (workflow, signal guide, tested pivots, preflight and identity-pivot scripts)
  - 107 unit tests and 3 end-to-end tests pass
  - See `docs/project_notes/bugs.md` (2026-12-18 entries)

### 2026-12-18 - SIG-017: Unsigned Commit Anomaly

- **Status**: Completed
- **Description**: Detect unsigned commits from identities whose commits are normally signed
- **URL**: N/A
- **Notes**:
  - New `src/signals/unsigned.rs`; signal name `unsigned_commit_anomaly` (11 detectors in the registry)
  - Fires on an unsigned commit when the author's commits are ≥80% signed, or the committer's are, each with ≥5 commits
  - Weight 1.0, +0.5 author condition, +0.5 committer condition, capped at 2.0
  - Signing counts are kept per author and per committer email (the committer is who signs)
  - Differs from the planned design: no repo-wide trigger, no CI allowlist exemption, and no `%G?` (it reports SSH-signed commits as unsigned without an allowed-signers file)
  - Signature presence comes from the raw `gpgsig` header and is not verified
  - 7 unit tests; the e2e test signs commits with a generated SSH key and plants an unsigned one
  - Related: ADR-009

### 2026-01-26 - ISSUE-008: Add Detector Registry Pattern for CLI Flags

- **Status**: Completed
- **Description**: Implemented DetectorRegistry pattern with CLI flags for selective signal enabling/disabling
- **URL**: N/A
- **Notes**:
  - Extended `SignalDetector` trait with `name()` and `description()` methods
  - Added `DetectorRegistry` struct with `list()`, `filtered()`, `validate_names()` methods
  - Added CLI flags: `--enable-signal`, `--disable-signal`, `--list-signals`
  - `--list-signals` prints all 10 detectors with descriptions and exits
  - Enable mode (whitelist): only specified signals run
  - Disable mode (blacklist): all signals except specified run
  - Validates signal names against registry, errors on unknown names
  - Detects conflicts (same signal in both enable and disable lists)
  - Added `enabled_signals` and `disabled_signals` fields to ScanConfig for reproducibility
  - Bumped schema_version to "mvp-004"
  - 5 new unit tests for DetectorRegistry
  - All 83 tests pass

### 2026-01-26 - ISSUE-007: Replace Custom Timestamp Parsing with Chrono

- **Status**: Completed
- **Description**: Replaced ~114 lines of custom ISO 8601 timestamp parsing with the chrono crate
- **URL**: N/A
- **Notes**:
  - Added `chrono = { version = "0.4", default-features = false, features = ["std"] }` dependency
  - Replaced `parse_timestamp()` (54 lines) with 4-line chrono equivalent
  - Replaced `parse_hour()` (18 lines) with 4-line chrono equivalent
  - Removed `parse_digits()` and `days_since_epoch()` helper functions (42 lines)
  - Net code reduction: ~104 lines
  - All 78 tests pass with no changes to assertions
  - Binary size: 1.5 MB (release build)

### 2026-01-26 - ISSUE-006: Add SizeMetrics Struct for Grouped Size Checks

- **Status**: Completed
- **Description**: Created SizeMetrics struct to encapsulate the common pattern of checking additions/deletions/files_changed as a group
- **URL**: N/A
- **Notes**:
  - Added `SizeMetrics` struct to `src/signals/mod.rs` with `from_non_ignored()`, `any_outlier()`, `all_outliers()` methods
  - Refactored `SizeOutlierDetector` to use `SizeMetrics::all_outliers()` (removed `check_size_outlier()` helper)
  - Refactored `MergeSizeOutlierDetector` to use `SizeMetrics::all_outliers()` (removed `check_merge_size_outlier()` helper)
  - Simplified `is_large_commit()` in `message_anomaly.rs` to use `SizeMetrics::any_outlier()`
  - Net code change: 84 additions, 92 deletions (-8 lines)
  - All 78 tests pass, no new clippy warnings

### 2026-01-26 - ISSUE-005: Extract File Stat Distribution Helper

- **Status**: Completed
- **Description**: Extract duplicated file stat distribution logic into a shared helper function
- **URL**: N/A
- **Notes**:
  - Added `distribute_file_stats(additions: u64, deletions: u64, files: usize) -> Vec<GitFileStat>` to `test_helpers.rs`
  - Refactored `make_commit_with_emails()` to use the helper (removed 27 lines)
  - Refactored `make_merge_commit()` to use the helper (removed 27 lines)
  - Total: ~50 lines of duplicated code replaced with 1-line calls to shared helper
  - All 78 tests pass, no new clippy warnings

### 2026-01-26 - ISSUE-004: Add TestFixture Struct to Reduce Test Boilerplate

- **Status**: Completed
- **Description**: Created TestFixture struct to eliminate repetitive 5-line test setup pattern across all signal detector tests
- **URL**: N/A
- **Notes**:
  - Added `TestFixture` struct to `src/signals/test_helpers.rs` with `new()`, `with_sensitive_defaults()`, `with_ci_defaults()` constructors
  - Added `context()` and `context_with_window()` methods for creating `CommitContext` instances
  - Refactored all 60 tests across 10 signal detector files to use TestFixture
  - Removed deprecated `make_test_context()` function
  - Net code reduction: 531 lines (833 deletions, 302 additions)
  - All 78 tests pass, no new clippy warnings

### 2026-01-26 - ISSUE-003: Extract Z-Score Utility Function

- **Status**: Completed
- **Description**: Extract duplicated Z-score calculation logic into a shared utility function
- **URL**: N/A
- **Notes**:
  - Added `compute_zscore_if_outlier(stats: &Welford, value: f64, threshold: f64) -> Option<f64>` to `signals/mod.rs`
  - Refactored `size_outlier.rs:check_size_outlier()` to use the utility (reduced from 18 to 5 lines)
  - Refactored `message_anomaly.rs:is_large_commit()` to use the utility (eliminated 3x inline duplication)
  - Refactored `merge_outlier.rs:check_merge_size_outlier()` to use the utility (reduced from 14 to 3 lines)
  - Reduced `message_anomaly.rs` from 538 to 513 lines
  - All 78 tests pass

### 2026-01-26 - SIG-004: Message Anomaly Signal

- **Status**: Completed
- **Description**: Detect commits with unusual message patterns
- **URL**: N/A
- **Notes**:
  - Added `message_length: Welford` field to ActorBaseline for per-actor message length tracking
  - Detects four anomaly types: `short` (< 10 chars), `generic_on_large`, `fixup_squash`, `length_outlier`
  - Fixed weight of 0.5 for all types (supporting signal with lower signal-to-noise ratio)
  - `length_outlier` requires ≥5 commits to establish baseline
  - Generic patterns: "fix", "update", "changes", "wip", "tmp", "test"
  - 10 new tests covering all anomaly types and edge cases

### 2026-01-26 - ISSUE-002: Cross-Branch Analysis Support

- **Status**: Completed
- **Description**: Add `--all-branches` flag to scan entire repository history across all refs
- **URL**: N/A
- **Notes**:
  - Added `--all-branches` CLI flag to scan command
  - Passes `--all` to `git log` when enabled (git automatically dedupes by SHA)
  - Updated `ScanConfig` report schema to include `all_branches` field
  - Bumped schema_version to "mvp-003"
  - Related: ADR-002

### 2026-01-26 - SIG-006: Actor-Level Aggregation and Ranking

- **Status**: Completed
- **Description**: Aggregate signals per actor and rank actors by total suspicion score
- **URL**: N/A
- **Notes**:
  - Added `actors` section to JSON report with ActorProfile struct
  - Per-actor fields: canonical_email, email_aliases, total_score, max_commit_score, total_commits, suspicious_commit_count, first_seen, last_seen, signal_counts, top_commits
  - Added `--actor-top-commits` CLI flag (default 5) for top N commits per actor
  - Added `--actor-ranking` CLI flag (default "total_score", alternative "max_commit_score")
  - Updated ScanStats with actor_count and suspicious_actor_count
  - Bumped schema_version to "mvp-002"

### 2026-01-26 - ISSUE-001: Cap Signal Weights at 3.0

- **Status**: Completed
- **Description**: Capped `size_outlier` and `first_time_large_change` signal weights at 3.0 to prevent unbounded z-scores from dominating total scores
- **URL**: N/A
- **Notes**:
  - Modified `check_size_outlier()` in `src/signals.rs` to use `zscore.min(3.0)`
  - Modified `FirstTimeLargeChangeDetector::detect()` to use `zscore.min(3.0)`
  - Raw z-score still visible in signal's `value` field (e.g., `z=7.42`)
  - Added `size_outlier_weight_capped` and `first_time_large_change_weight_capped` tests
  - Related: ADR-006

### 2026-01-23 - MVP-001: Define CLI interface and JSON report schema

- **Status**: Completed
- **Description**: Defined CLI flags, report schema, and example JSON output for the MVP
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/1>
- **Notes**: Documented scan command and streaming assumptions

### 2026-01-23 - MVP-002: Implement git log streaming parser

- **Status**: Completed
- **Description**: Parse metadata, numstat, and paths from a single streaming git log command
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/2>
- **Notes**: Added streaming parser with binary markers, wired scan to count commits

### 2026-01-23 - MVP-003: Baseline statistics (online)

- **Status**: Completed
- **Description**: Added Welford stats for size metrics and per-actor time-of-day histograms
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/3>
- **Notes**: Baselines computed per author during scan; memory bounded by actor count

### 2026-01-23 - MVP-004: Anomaly scoring and top-N ranking

- **Status**: Completed
- **Description**: Score commits against baselines, capture explainable signals, and keep top suspicious results
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/4>
- **Notes**: Store explainable signal reasons for each commit

### 2026-01-23 - MVP-005: JSON output pipeline

- **Status**: Completed
- **Description**: Emit JSON report with metadata, suspicious commits, scoring details, and alias-normalized identities
- **URL**: <https://github.com/bhendo/git-analyzer-codex/issues/5>
- **Notes**: Alias file parsing and normalization wired into scan/output

### 2026-01-23 - REFACTOR-001: Modular Architecture with Signal Trait

- **Status**: Completed
- **Description**: Refactored monolithic main.rs (~333 lines) into focused modules
- **URL**: N/A (internal refactoring)
- **Notes**:
  - Phase 1: Extracted `report.rs` (61 lines) - all serializable structs
  - Phase 2: Extracted `signals.rs` (198 lines) - SignalDetector trait, SizeOutlierDetector, OffHoursDetector
  - Phase 3: Extracted `snapshot.rs` (82 lines) - CommitSnapshot for PERF-001 prep
  - Phase 4: Extracted `scanner.rs` (187 lines) - Scanner struct for orchestration
  - main.rs reduced to 117 lines (CLI + orchestration only)

### 2026-01-23 - SIG-001: Author/Committer Mismatch Signal

- **Status**: Completed
- **Description**: Detect commits where author and committer identities differ unexpectedly
- **URL**: N/A
- **Notes**:
  - Added `allowlist.rs` with CIAllowlist for filtering known bots
  - Extended CommitContext with aliases, all_baselines, ci_allowlist
  - Implemented AuthorCommitterMismatchDetector with tiered weights (1.0 base, +1.0 new author, +0.5 unknown committer)
  - Added `--ci-allowlist` CLI flag for custom bot emails
  - 7 new tests covering detection, filtering, and weight tiers

### 2026-01-26 - SIG-002: First-Time Contributor with Large Changes

- **Status**: Completed
- **Description**: Flag actors whose first commit(s) are unusually large or touch sensitive areas
- **URL**: N/A
- **Notes**:
  - Tracks first N commits (configurable, default 3) per actor
  - Scores based on size percentile relative to repo-wide first-commit baseline
  - Higher weight if first commit touches sensitive paths

### 2026-01-26 - SIG-003: Sensitive Path Touches Signal

- **Status**: Completed
- **Description**: Detect commits that modify security-sensitive files (CI configs, dependency manifests, credentials, build scripts)
- **URL**: N/A
- **Notes**:
  - Added `sensitive_paths.rs` with SensitiveCategory enum and SensitivePathConfig
  - Default patterns for CI/CD (1.0), Dependencies (0.5), Credentials (1.0), Build Scripts (1.0)
  - Weight formula: base_weight + rarity_bonus (up to 2.0 for rare sensitive touches)
  - Added `--sensitive-paths` CLI flag for custom patterns file (format: `pattern:category`)
  - Tracks per-actor sensitive touch rate for rarity bonus calculation
  - 4 new unit tests + 7 sensitive_paths module tests

### 2026-01-26 - SIG-007: File Ownership Anomaly Signal

- **Status**: Completed
- **Description**: Detect when a contributor modifies files in directories they have never touched before
- **URL**: N/A
- **Notes**:
  - Tracks per-actor directory history at depth 2 (e.g., `src/auth/`)
  - Triggers when >50% of files in commit are in unfamiliar directories
  - Weight range 1.0-3.0 based on new contributor status, sensitive paths, unfamiliar ratio
  - Requires ≥5 commits to establish meaningful baseline

### 2026-01-26 - SIG-008: Author/Committer Time Gap Signal

- **Status**: Completed
- **Description**: Detect large delta between author_time and committer_time
- **URL**: N/A
- **Notes**:
  - Triggers when gap exceeds 7 days
  - Weight formula: `1.0 + 0.5 * log2(gap_days / 7)`, capped at 3.0
  - Useful for detecting rebased malicious commits or timestamp manipulation

### 2026-01-23 - SIG-009: Size Outlier Signal

- **Status**: Completed
- **Description**: Detect commits where size metrics are statistical outliers for the actor
- **URL**: N/A (MVP signal)
- **Notes**:
  - Checks additions, deletions, files_changed against per-actor baselines
  - Triggers when value > 2 z-scores above actor's mean
  - Weight is the z-score value itself
  - Package manager lockfiles excluded from calculations (ADR-005)

### 2026-01-23 - SIG-010: Off-Hours Signal

- **Status**: Completed
- **Description**: Detect commits made during unusual hours for the actor
- **URL**: N/A (MVP signal)
- **Notes**:
  - Triggers when UTC hour accounts for ≤5% of actor's commits
  - Requires ≥20 commits before signal can fire
  - Weight: 1.0 standard, 1.5 if hour ratio ≤2%

### 2026-01-26 - SIG-011: Binary-Heavy Commits

- **Status**: Completed
- **Description**: Detect commits with high ratio of binary files
- **URL**: N/A
- **Notes**:
  - Triggers when ≥50% of files are binary AND commit has ≥2 files
  - Weight formula: `ratio * (1 + 0.5 * log2(binary_count))`, capped at 3.0

### 2026-01-26 - SIG-012: Merge Size Outlier

- **Status**: Completed
- **Description**: Detect merge commits with unusual size characteristics
- **URL**: N/A
- **Notes**:
  - Detects merge commits (parents > 1) with size outlier characteristics
  - Weight formula: `max_zscore + 0.5`, capped at 3.0

## Tips

- Keep descriptions brief (1-2 lines max)
- Always include ticket URL for easy reference
- Update status if work gets blocked or resumed
- Optional: Group by week or sprint for better organization
- Don't duplicate ticket details - link to source of truth
- Clean out very old entries periodically (3+ months)
- Include both Jira and GitHub tickets as appropriate
