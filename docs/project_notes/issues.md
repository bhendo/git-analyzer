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

## Entries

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

## Tips

- Keep descriptions brief (1-2 lines max)
- Always include ticket URL for easy reference
- Update status if work gets blocked or resumed
- Optional: Group by week or sprint for better organization
- Don't duplicate ticket details - link to source of truth
- Clean out very old entries periodically (3+ months)
- Include both Jira and GitHub tickets as appropriate

## Planned Work

### SIG-002: First-Time Contributor with Large Changes

- **Status**: Completed (2026-01-26)
- **Priority**: High
- **Description**: Flag actors whose first commit(s) are unusually large or touch sensitive areas
- **Rationale**: Compromised credentials or malicious insiders often make significant changes early. Legitimate new contributors typically start small.
- **Implementation Details**:
  - Track first N commits (configurable, default 3) per actor
  - Score based on size percentile relative to repo-wide first-commit baseline
  - Higher weight if first commit touches sensitive paths (see SIG-003)
  - Consider time-decay: first commits years ago are less suspicious than recent ones
- **Signals to emit**: `first_time_large_change` with commit count, size metrics, and percentile

### SIG-003: Sensitive Path Touches

- **Status**: Completed (2026-01-26)
- **Notes**: See completed work entry above

### SIG-008: Author/Committer Time Gap

- **Status**: Completed (2026-01-26)
- **Notes**: See completed work entry above

### SIG-007: File Ownership Anomaly

- **Status**: Completed (2026-01-26)
- **Priority**: Critical (Research-validated)
- **Description**: Detect when a contributor modifies files they have never touched before
- **Notes**: See completed work entry above

### SIG-004: Unusual Commit Message Patterns

- **Status**: Planned
- **Priority**: Medium
- **Description**: Flag commits with message anomalies that deviate from actor or repo norms
- **Rationale**: Attackers may use generic messages to avoid scrutiny, or messages that don't match an actor's typical style.
- **Implementation Details**:
  - Detect anomalies:
    - Empty or near-empty messages (< 10 chars)
    - Messages that don't match actor's typical patterns (e.g., usually uses conventional commits, suddenly doesn't)
    - Unusual language or character sets for the actor
    - Generic messages like "fix", "update", "changes" on large commits
  - Build per-actor message length baseline (mean/stddev)
  - Optional: detect if message references non-existent issues/tickets
- **Signals to emit**: `message_anomaly` with anomaly type, message snippet, and baseline comparison

### SIG-005: Cross-Branch Analysis Support

- **Status**: Planned
- **Priority**: High
- **Description**: Add `--all-branches` flag to scan entire repository history across all refs
- **Rationale**: Malicious code can be introduced on any branch. Current implementation only scans HEAD.
- **Implementation Details**:
  - Add `--all-branches` CLI flag
  - Pass `--all` to `git log` when enabled
  - Handle duplicate commits that appear in multiple branches (dedupe by SHA)
  - Consider `--branches` and `--remotes` variants for finer control
- **Related**: ADR-002

### SIG-006: Actor-Level Aggregation and Ranking

- **Status**: Planned
- **Priority**: High
- **Description**: Aggregate signals per actor and rank actors by total suspicion score
- **Rationale**: Security analysts need to answer "who should I investigate?" not just "which commits are suspicious?"
- **Implementation Details**:
  - Add `actors` section to JSON report
  - Per-actor fields: canonical identity, total score, signal counts by type, top N suspicious commits
  - Rank actors by total score or configurable metric (e.g., max single commit score)
  - Include actor metadata: first seen, last seen, total commits, email aliases
- **Related**: ADR-002

### PERF-001: Single-Pass Streaming with Delayed Scoring

- **Status**: Planned
- **Priority**: High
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

### REFACTOR-001: Modular Architecture with Signal Trait

- **Status**: Completed (2026-01-23)
- **Priority**: High (prerequisite for SIG-* and PERF-001)
- **Description**: Refactor monolithic main.rs into focused modules to enable clean signal and feature additions
- **Rationale**: Current structure makes adding new signals and single-pass scanning difficult. This refactoring unblocks all planned work.
- **Implementation Details**:
  - **Phase 1: Extract report.rs**
    - Move all `#[derive(Serialize)]` structs: `Report`, `ScanConfig`, `ScanStats`, `SuspiciousCommit`, `Identity`, `Signal`, `CommitSummary`
    - Add `ActorReport` struct for SIG-006
    - Keep main.rs focused on CLI and orchestration
  - **Phase 2: Extract signals.rs**
    - Define `SignalDetector` trait with `name()` and `detect()` methods
    - Define `CommitContext` struct (commit data + actor baseline reference)
    - Migrate `size_outlier` signal to `SizeOutlierDetector`
    - Migrate `off_hours` signal to `OffHoursDetector`
    - Update `score_commit` to iterate registered detectors
  - **Phase 3: Extract snapshot.rs**
    - Define `CommitSnapshot` with minimal fields: sha, actor_key, timestamp, additions, deletions, files_count, message_len
    - Add `paths: Vec<String>` for sensitive path detection (SIG-003)
    - Implement `From<&GitCommit>` for easy conversion
  - **Phase 4: Extract scanner.rs**
    - Move `scan_git_log` function
    - Add `Scanner` struct to manage baselines, buffering, and scoring
    - Prepare for single-pass implementation (PERF-001)
- **Testing**: Each phase should maintain passing tests; add unit tests for new modules
- **Related**: ADR-004
- **Blocks**: SIG-001, SIG-002, SIG-003, SIG-004, SIG-006, PERF-001

### SIG-011: Binary-Heavy Commits

- **Status**: Completed (2026-01-26)
- **Priority**: High
- **Description**: Detect commits with high ratio of binary files
- **Rationale**: Binary files can hide malicious payloads and are harder to review
- **Implementation Details**:
  - Detect binary files via numstat "-" entries (already available in parser)
  - Trigger when ≥50% of files are binary AND commit has ≥2 files
  - Weight formula: `ratio * (1 + 0.5 * log2(binary_count))`, capped at 3.0
- **Signals emitted**: `binary_heavy` with binary count, total count, ratio
- **Future Consideration**: Add `--binary-hashes` flag to output SHA256 hashes of detected binary files in a format compatible with VirusTotal CLI or bulk lookup tools. This keeps the core tool fast and network-independent while enabling users to check suspicious binaries externally. (Discussed 2026-01-26; VT API integration deemed scope creep)

### SIG-012: Merge Size Outlier

- **Status**: Completed (2026-01-26)
- **Priority**: High
- **Description**: Detect merge commits with unusual size characteristics
- **Rationale**: Malicious changes can be hidden in large merge commits which are often rubber-stamped
- **Implementation Details**:
  - Detect merge commits (parents > 1, already available)
  - Apply size_outlier logic with bonus weight (0.5) for merges
  - Triggers when any size metric (additions, deletions, files) exceeds 2 z-scores
  - Weight formula: `max_zscore + 0.5`, capped at 3.0
- **Signals emitted**: `merge_size_outlier` with parent count, z-score, size metrics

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
