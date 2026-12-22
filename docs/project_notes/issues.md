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

### ISSUE-016: Tenure and Prior-Edit Counts From the Full History Under --since

- **Status**: Planned
- **Priority**: Medium
- **Description**: With `--since`, read each author's first commit and the earlier edits to sensitive files from the history before the window
- **Rationale**: Found in review on 2026-12-21. A windowed scan cannot tell a returning author from a new one, so `new_author` is switched off under `--since`. `sensitive_path` counts only edits inside the window, so an author with 12 earlier dependency edits before the window is weighed as an outsider (1.5 instead of 0.5 in the reviewer's run)
- **Implementation Details**:
  - First commits need only a header pass over the earlier history, which is cheap
  - Prior-edit counts need file names for the earlier history, which costs about as much as a baseline pass. Decide whether `--since` should stay fast
  - This changes what `--since` is documented to do ("shrinks the baselines too")
  - 2026-12-22 (ISSUE-018): a scan with `--since` treats the history start as unknown, so a category's first edit inside the window gets no first-edit bonus. When earlier edits are read from before the window, the real history start can be read there too

### ISSUE-017: new_author Trusts Self-Declared Author Dates

- **Status**: Planned
- **Priority**: Medium
- **Description**: A newcomer can stop `new_author` from firing by backdating the author date of one earlier harmless commit
- **Rationale**: Found in review on 2026-12-21, run on a throwaway repository. A new identity's workflow commit scores 3.0 and is reported with honest dates. With the identity's first commit backdated 60 days it scores 2.0 and is not. The backdated commit has only a dates signal (2.55), so it is held back too
- **Implementation Details**:
  - Options: also count an author as new while they have few earlier commits, which dates cannot fake; or measure tenure from commit dates and the parent's date
  - Both move default scores, so measure on the known-bad test first

### ISSUE-020: Direct Commit by an Identity That Has Never Committed Here

- **Status**: Planned
- **Priority**: Medium (Claude's ranking on 2026-12-22, not yet confirmed)
- **Description**: No signal measures that a commit's committer has never been a committer in this history before
- **Rationale**: Noted twice in `research.md` and never ticketed
  - The planted rewritten-history commit has the same two signals as 12 real xz commits. What separates it is that its committer had never committed there
  - The Amazon Q commit in aws-toolkit-vscode (`678851bb`) scores 0. A first-time identity is its own author and committer, in a project where outsiders' work lands through merges
- **How thin the evidence is**: one real commit and one planted one. How often an honest first-time committer appears has not been counted on any history. Nobody has checked whether SIG-013 to SIG-016 would fire on a missed label
- **Implementation Details**:
  - Start with a count, not a signal: per test history, how many commits are the first by their committer, and how many of those are also the first by their author
  - Like `new_author` it may only make sense as context for other evidence. The Amazon Q commit has no other evidence, so context alone would not report it
  - Moves default scores if built, so measure on the known-bad test first
- **Wording**: written by Claude on 2026-12-22 from the two notes in `research.md`, not reviewed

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

### 2026-12-22 - ISSUE-018: A Category's First Edit Counts as an Outsider's

- **Status**: Completed
- **Description**: `sensitive_path` gives the first edit a category ever gets the outsider bonus once the history is more than 30 days old. Before, that edit got no bonus however old the repository was
- **URL**: N/A
- **Notes**:
  - `rarity_bonus` takes a third argument: whether the project was still being set up. `SETUP_DAYS` is set to `NEW_AUTHOR_DAYS` (30) and the bonus is the existing +1.0, so no number is new
  - With `--since` the scanner gives detectors no history start, and a first edit inside the window gets no bonus. The date-window e2e test did not check the weight before; the check was added first and failed until the scanner change
  - Known-bad test: Megalodon 3 of 7 → 6 of 7. As the repositories are today 14 → 17 of 31 labelled commits, incidents 3 of 9 as before. With tags rebuilt 76 of 76 as before
  - Cost on the 21 histories: 25 commits moved, at most three per history. Two honest commits are newly reported (event-stream's first `.travis.yml`, php-src's first test certificates)
  - Still missed: the Megalodon commit in esp-wiz-toe, whose history was six days old
  - Tests: 4 unit tests replace 1; 4 new e2e tests (41-day-old project, week-old project, the maintainer's first and second edit, a backdated author date); the date-window e2e test now checks the weight. 137 unit and 17 e2e tests pass
  - `schema_version` stays `mvp-006`: no field and no value format changed
  - Results in `eval/results/2026-12-22-first-edit-bonus.json`, now the baseline for `compare`
  - Findings and limits: `research.md`, "Known-Bad Test: First Edit to a Sensitive Category". Decision: ADR-012, revised
  - Planned from this work: ISSUE-020 (a direct commit by an identity that has never committed here)

### 2026-12-21 - ISSUE-019: Grow the Known-Bad Test Set

- **Status**: Completed
- **Description**: The labelled set grows from 9 commits in 5 histories to 107 commits in 21 histories from 11 incidents, and now holds real forged-identity, rewritten-history and hijacked-tag commits. As the repositories are today the tool reports 14 of 31 labelled commits; with the two hijacks' tags rebuilt it reports the other 76 of 76
- **URL**: N/A
- **Notes**:
  - New cases in `eval/known_bad.toml`: colors, aws-toolkit-vscode, reviewdog-action-setup, trivy-action (75 commits), 7 Megalodon histories, 5 ForceMemo histories. xz goes from 4 labelled commits to 12
  - Every label was written down before the analyzer ran on it, and none was dropped afterwards
  - Corrected: the three label-list hashes recorded as "no longer resolve" in minimap belong to other repositories. One is the colors.js sabotage (added), one is node-ipc (its upstream no longer has the commit), one was found nowhere
  - Corrected: two xz labels cited pages that do not contain their hash. Both now cite the maintainer's review notes, which do
  - `eval/known_bad.py`: fetches a labelled commit by hash and rebuilds the tag that pointed at it (`tag`), groups cases by `incident`, prints a summary by incident with rebuilt-tag cases totalled apart, prints long cases in groups, and reports a deleted repository as unavailable instead of stopping
  - Safety rule read more narrowly than before: two caches now hold tags that point at attacker commits (see `key_facts.md`, "Known-Bad Evaluation")
  - Results in `eval/results/2026-12-21-grown-set.json`; the original nine commits score exactly as in `2026-12-21-after.json`
  - No signal, weight or threshold changed
  - Findings and limits: `research.md`, "Known-Bad Test: Grown Set"

### 2026-12-21 - ISSUE-015: Review Fixes Before Landing

- **Status**: Completed
- **Description**: A code review of the day's changes found seven problems. Four were fixed before the first commit, one was half fixed, and two are planned
- **URL**: N/A
- **Notes**:
  - Triage rule: fix what makes the branch hide a commit that `main` reports, or silently breaks an existing flag. Plan the rest
  - Copies: a shared key now only makes commits candidates, and `git patch-id` over a zero-context diff decides (ADR-011). A forged look-alike went from score 0 to 5.05 and reported. xz, every branch: 1,358 copies (was 1,379), 205 reported (was 195)
  - Kinds: `unsigned_commit_anomaly` is its own kind, "signing" (ADR-010). An unsigned commit in a signer's name by an unknown committer is reported again. Cost: one more report in php-src, none in the other four histories
  - `--min-signal-kinds` is lowered, with a warning, to what the active signals can reach, so `--enable-signal` scans are not empty
  - Half fixed: `new_author` does not run with `--since`, and says so. The other half of that finding, `sensitive_path` counting earlier edits inside the window only, is planned (ISSUE-016)
  - `*/.vscode/tasks.json` added to the sensitive patterns
  - Four new e2e tests: forged look-alike (text and binary), one-signal scan, date window, unsigned commit by an unknown committer
  - Planned, not fixed: ISSUE-017 (backdated first commit) and ISSUE-018 (first-ever edit to a sensitive category), plus the rest of the date-window finding in ISSUE-016
  - Each bug is in `bugs.md` under 2026-12-21

### 2026-12-21 - ISSUE-010: Known-Bad Evaluation Harness

- **Status**: Completed
- **Description**: A repeatable test that scans public repositories containing commits documented as malicious and reports where those commits rank and how many commits are reported in all
- **URL**: N/A
- **Notes**:
  - `eval/known_bad.toml` (five cases, nine labelled commits, each with a source), `eval/known_bad.py` (`run`, `compare`), `eval/results/` (saved runs)
  - Not covered: the Octopus Scanner repositories, and three further minimap commits from the published list (one of four is labelled)
  - Cases: event-stream, xz, thegreatsuspender, minimap, php-src (slow tier). Histories are pinned to a commit
  - Repositories are cloned bare into `target/known-bad/` and never checked out or built. The Octopus Scanner repositories are left out because their trees hold the malware
  - It reports and does not assert, so a miss is a result and not a failing test
  - "Before" baseline saved in `eval/results/2026-12-21-before.json`; it reproduces the hand-run numbers in `research.md` (xz 172 reported, payload at 4.8; event-stream payload at 0.5)
  - Run with `uv run eval/known_bad.py run`; see `key_facts.md`, "Known-Bad Evaluation"

### 2026-12-21 - ISSUE-011: Sensitive-File Rarity Judged Against the Repository

- **Status**: Completed
- **Description**: `sensitive_path` now asks whether the actor is one of the repository's usual editors of that category of file, instead of how often the actor's own commits touch sensitive files; the default pattern list is wider
- **URL**: N/A
- **Notes**:
  - Rarity bonus: +1.0 under 5% of the category's earlier edits and fewer than 10; +0.5 under 10% and fewer than 20; none when nobody edited the category before
  - Counts are per category and order-aware (only commits before the scored one), kept as running counters in the scoring pass
  - New default patterns: build files, action definitions, and a new `editor_task` category (`.vscode/tasks.json`)
  - Signal value changed from `touch_rate=` to `category= prior_edits= repo_prior_edits=`
  - Measured on xz at 3.0: rule alone 172 → 165; wider list 165 → 199
  - event-stream payload 0.5 → 1.5 on this signal
  - Related: ADR-012

### 2026-12-21 - ISSUE-012: Report Only on Two Kinds of Evidence

- **Status**: Completed
- **Description**: A commit is reported when its score reaches the threshold and its signals are of at least two different kinds
- **URL**: N/A
- **Notes**:
  - Each detector declares a kind: size, content, target, location, identity, dates, timing, message, refs, tenure
  - New flag `--min-signal-kinds` (default 2; 1 restores the old rule). `--threshold` stays 3.0; `--threshold 0` still lists everything
  - New report fields `suspicious[].signal_kinds`, `scan.min_signal_kinds`, `stats.held_back_count`
  - `--list-signals` shows each signal's kind
  - Held back in the four small test histories: 85 commits, 66 of them on `size_outlier` alone and 17 on `author_committer_time_gap` alone
  - First built with identity and date signals as one kind. That held back a planted rewritten-history commit the old tool reported, so they were split the same day; both planted shapes are now e2e tests
  - Review then found the same fault one level down: the committer and the missing signature were one kind. `unsigned_commit_anomaly` became its own kind, "signing" (ISSUE-015)
  - Related: ADR-010 (revises ADR-008)

### 2026-12-21 - SIG-018: Commit Dated Before Its Parent

- **Status**: Completed
- **Description**: `commit_older_than_parent` fires when a commit's committer date is more than a day before its parent's
- **URL**: N/A
- **Notes**:
  - New `src/signals/older_than_parent.rs`; kind dates; weight 1.5, or 2.5 from 30 days
  - Parent dates are looked up through the existing `git cat-file --batch` process on the scoring pass; nothing is stored
  - Base rate: 5 of 3,207 commits in xz, 27 of 152,157 in php-src, 0 in the other three histories
  - 2026-12-21 (ISSUE-019): fires on all 75 real Trivy look-alike commits, 72 of them at the 2.5 weight
  - 5 unit tests; e2e test plants a commit dated 20 days before its parent

### 2026-12-21 - SIG-019: Tag on No Branch

- **Status**: Completed
- **Description**: `tag_only_commit` fires on a commit that a tag points at and no branch contains
- **URL**: N/A
- **Notes**:
  - New `src/signals/tag_only.rs` and `src/refs.rs`; kind refs; weight 1.5
  - Remote-tracking branches count as branches. A repository with no branch at all is skipped
  - Reached only with `--all-branches` (or when HEAD is itself such a tag)
  - Base rate: 2 of 266 tags in minimap, 0 in event-stream, xz and thegreatsuspender. Not measured on php-src, whose test clone holds one branch. No real hijacked tag was available to test against; the e2e case is synthetic
  - 2026-12-21 (ISSUE-019): two real tag hijacks are now in the known-bad test, with their tags rebuilt. The signal fires on all 76 commits (75 Trivy, 1 reviewdog)
  - 2 unit tests; e2e test tags a detached commit

### 2026-12-21 - SIG-020: New-Author Context

- **Status**: Completed
- **Description**: `new_author` adds weight to other evidence when the author first appeared within 30 days; it never fires alone
- **URL**: N/A
- **Notes**:
  - New `src/signals/new_author.rs`; kind tenure; weight 1.0 within 7 days, 0.5 within 30
  - Corroborates signals about what a commit changes, where and when; not identity or date signals. Without that exclusion 46 more xz commits would reach the threshold on two kinds: patches by 40 authors, 45 of them committed by the maintainer
  - Authors present in the history's first 30 days are not new
  - New trait method `SignalDetector::corroborates()`
  - 6 unit tests; e2e test covers a newcomer's plain commit, dependency edit and applied patch

### 2026-12-21 - ISSUE-013: Cherry-Picked Copies Scored Once

- **Status**: Completed
- **Description**: With `--all-branches`, a change that sits on several branches is recognised and scored on its oldest commit
- **URL**: N/A
- **Notes**:
  - New `src/copies.rs`: key is author name and email, author date, subject, and each file's path and line counts. Commits sharing a key are compared by content before any is treated as a copy (added in review, ISSUE-015)
  - Copies do not count again in author baselines, are scored only by `unsigned_commit_anomaly`, `commit_older_than_parent` and `tag_only_commit`, and carry `copy_of`; originals carry `copies`
  - New flag `--keep-copies`; new fields `scan.collapse_copies`, `stats.copy_commits`
  - xz, every branch: 1,358 copies of 4,817 commits. The final build reports 597 commits with `--keep-copies` and 205 without (622 before the day's changes)
  - `unsigned_commit_anomaly` judges a copy by its committer's signing habit only
  - A forged commit that reuses metadata but changes files, or changes other lines in the same files, is not a copy (e2e tests)
  - Related: ADR-011

### 2026-12-21 - ISSUE-014: Corrected Overstated Claims About the Founding Paper

- **Status**: Completed
- **Description**: The notes said the tool implements 4 of 5 Anomalicious factors and that the paper found 53.33% of malicious commits while flagging under 1%
- **URL**: N/A
- **Notes**:
  - `research.md` top section and `anomaly_signals.md` sources section rewritten: related signals for 4 of 5 factor headings, none of the 7 decision rules exactly; the two percentages come from different runs
  - README "Limits" now states what the known-bad test shows instead of "no ground-truth evaluation yet"
  - Bumped schema_version to "mvp-006" for ISSUE-011, ISSUE-012, ISSUE-013 and the three new signals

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
