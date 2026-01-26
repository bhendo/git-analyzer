# Architectural Decisions Template

This file demonstrates the format for logging architectural decisions (ADRs). Use bullet lists for clarity.

## Format

Each decision should include:

- Date and ADR number
- Context (why the decision was needed)
- Decision (what was chosen)
- Alternatives considered
- Consequences (trade-offs, implications)

## Tips

- Number decisions sequentially (ADR-001, ADR-002, etc.)
- Always include date for context
- Be honest about trade-offs (use ✅ and ❌)
- Keep alternatives brief but clear
- Update decisions if they're revisited/changed
- Focus on "why" not "how" (implementation details go elsewhere)

## Entries

### ADR-001: Rust CLI with Streaming, In-Memory Analysis (2026-01-23)

**Context:**

- Need a portable command line tool for security analysis across very large git histories
- Repositories may have millions of commits, so per-commit storage is not feasible
- Output should be JSON-first for automation and downstream analysis

**Decision:**

- Build a Rust CLI that performs streaming analysis without persistent storage
- Use a two-pass scan to compute baselines then score anomalies while keeping memory bounded
- Emit JSON reports (text output deferred)

**Alternatives Considered:**

- Persistent database (Postgres/SQLite) -> Rejected: portability and operational overhead
- Single-pass with approximate baselines -> Rejected: accuracy trade-offs for anomaly scoring
- Non-Rust runtime (Python/Node) -> Rejected: performance and memory efficiency concerns at scale

**Consequences:**

- ✅ Portable, fast CLI with low runtime dependencies
- ✅ Handles very large repos with bounded memory
- ✅ JSON output integrates with other tools easily
- ❌ Two-pass scan increases runtime for large histories
- ❌ Text output requires additional implementation later

### ADR-002: Cross-Branch Scanning and Actor-Level Aggregation (2026-01-23)

**Context:**

- Primary use case is security analysts investigating potential compromised developers over long time periods (years)
- Need to answer "who are the most suspicious actors?" not just "which commits are anomalous?"
- Malicious code could be introduced on any branch, not just main/master
- Current implementation only scans the current branch and outputs commit-level rankings

**Decision:**

- Add `--all-branches` flag to scan all refs (uses `git log --all`)
- Add actor-level aggregation to the JSON report with per-actor suspicion scores
- Actor scores aggregate signals across all their commits (total score, signal counts, top commits)
- Maintain commit-level output for drill-down investigation

**Alternatives Considered:**

- Branch-specific scanning with explicit branch list -> Rejected: too manual for large repos with many branches
- Actor-only output (no commits) -> Rejected: analysts need commit-level detail to investigate
- Separate `actors` subcommand -> Rejected: adds complexity; better to include both views in one scan

**Consequences:**

- ✅ Directly answers "who should I investigate?" with ranked actors
- ✅ Covers all branches where malicious code could be introduced
- ✅ Maintains commit-level detail for deep investigation
- ❌ `--all` increases scan time and memory for repos with many branches
- ❌ Actor aggregation adds complexity to the report schema (schema version bump needed)

### ADR-003: Single-Pass Streaming with Delayed Scoring (2026-01-23)

**Context:**

- Target repositories may have millions of commits
- Current two-pass approach (baseline pass + scoring pass) doubles scan time
- ADR-001 rejected single-pass with approximate baselines due to accuracy concerns
- Need a solution that maintains accuracy while eliminating the second pass

**Decision:**

- Implement single-pass streaming with per-actor commit buffering and delayed scoring
- During the stream:
  - Build baselines incrementally using Welford's algorithm (already implemented)
  - Buffer the first N commits per actor (configurable, default 50) in memory
  - Once an actor exceeds N commits, score new commits immediately against their baseline
- After the stream completes:
  - Re-score all buffered commits against final baselines
  - Merge buffered results into the main suspicious list
- The buffer size N is chosen so baselines are statistically meaningful before scoring begins

**Alternatives Considered:**

- Keep two-pass approach -> Rejected: unacceptable for million-commit repos
- Approximate baselines (reservoir sampling) -> Rejected: accuracy concerns for anomaly detection
- Incremental scanning with persistence -> Deferred: valuable for repeat scans but adds operational complexity; can be added later as complementary optimization
- Parallel git log processes -> Rejected: git log is largely single-threaded; complexity not justified

**Consequences:**

- ✅ Eliminates second full pass through git history
- ✅ Maintains scoring accuracy (buffered commits scored against final baselines)
- ✅ Bounded memory increase (N commits × number of actors)
- ✅ Compatible with existing streaming architecture
- ❌ Actors with fewer than N total commits have all commits buffered (acceptable)
- ❌ Slight code complexity increase for buffer management

### ADR-004: Modular Architecture with Signal Trait (2026-01-23)

**Context:**

- Current `main.rs` is monolithic (~330 lines) with CLI, report structs, scanning, and scoring
- Signal detection logic is hardcoded in `score_commit()` function
- Planned work includes 4+ new signal types (SIG-001 through SIG-004)
- Single-pass scanning (ADR-003) requires commit buffering abstraction
- Actor aggregation (ADR-002) needs dedicated data structures
- Adding features to current structure would create unmaintainable code

**Decision:**

- Refactor into focused modules:
  - `signals.rs`: Define `SignalDetector` trait and signal implementations
  - `report.rs`: All serializable report structs (commit, actor, summary)
  - `scanner.rs`: Scan orchestration, buffering, baseline/scoring coordination
  - `snapshot.rs`: Lightweight `CommitSnapshot` for buffering (subset of GitCommit fields)
- Signal detection via trait:
  ```rust
  pub trait SignalDetector {
      fn name(&self) -> &'static str;
      fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Option<Signal>;
  }
  ```
- Scanner iterates registered detectors, making signal addition/removal declarative
- `CommitSnapshot` holds only scoring-relevant fields: sha, actor, timestamp, additions, deletions, files_count, message_len, paths (for sensitive path detection)

**Alternatives Considered:**

- Keep monolithic structure, add signals inline -> Rejected: unmaintainable, violates single-responsibility
- Use enums instead of trait for signals -> Rejected: less extensible, harder to test individual signals
- Full ECS-style architecture -> Rejected: over-engineered for current scope

**Consequences:**

- ✅ Adding new signals becomes declarative (implement trait, register detector)
- ✅ Each module is testable in isolation
- ✅ Clear ownership: scanner owns orchestration, signals own detection logic
- ✅ `CommitSnapshot` enables memory-efficient buffering for PERF-001
- ✅ `report.rs` provides natural home for actor aggregation structs
- ❌ Initial refactoring effort before new features
- ❌ Slight indirection cost (trait dispatch), negligible for this workload

### ADR-005: Exclude Package Manager Lockfile Churn from Size-Based Signals (2026-01-23)

**Context:**

- Size-based signals were over-triggering on dependency lockfile updates
- Lockfile changes are common and often large even for legitimate work
- We want early-commit and size anomaly signals to focus on substantive code changes

**Decision:**

- For all size-based signals and baselines, subtract changes to common package manager lockfiles
- Treat commits with only lockfile changes as non-signal for size-based detections
- Keep lockfile changes in the overall commit summary for reporting

**Alternatives Considered:**

- Ignore lockfiles only for the first-time large change signal -> Rejected: inconsistent signal behavior
- Ignore only when lockfiles are the sole files changed -> Rejected: still over-weights mixed commits
- Keep raw totals and adjust thresholds -> Rejected: brittle and repo-specific

**Consequences:**

- ✅ Fewer false positives from dependency updates
- ✅ Consistent behavior across size-based signals
- ✅ Maintains visibility into lockfile changes via commit summaries
- ❌ Size-based baselines exclude some real change volume
- ❌ May under-weight commits dominated by lockfile churn plus small code changes

### ADR-006: Cap All Signal Weights at 3.0 (2026-01-26)

**Context:**

- Signal weights are summed to produce a commit's total suspicion score
- Most signals use fixed weights or log-scaled formulas capped at 3.0
- However, `size_outlier` and `first_time_large_change` use raw z-scores as weights with no cap
- Commit sizes follow heavy-tailed distributions, so z-scores of 5-10+ are common for large commits
- A single large commit can produce multiple `size_outlier` signals (additions, deletions, files_changed), each with high z-scores
- This causes size-based signals to dominate total scores, drowning out other meaningful signals

**Decision:**

- Cap all signal weights at 3.0, including `size_outlier` and `first_time_large_change`
- The raw z-score is still included in the signal's `value` field for transparency
- Weight formula for z-score signals becomes: `min(zscore, 3.0)`

**Research Support:**

The 3.0 cap is grounded in established statistical and ML research:

1. **3-Sigma Rule**: The three-sigma rule is a widely accepted heuristic where z > 3 represents a "critical anomaly" (99.7% of normally distributed data falls within 3σ). Beyond this threshold, we have high statistical confidence the value is anomalous - additional z-score magnitude provides diminishing diagnostic value.

2. **Ensemble Detector Fairness**: Research on combining multiple anomaly detectors shows that unbounded scores from one detector cause it to "dominate" the ensemble, "limiting effective utilization of diversity." Normalizing to a common bounded range before combination is standard practice.

3. **Actionable Thresholds**: IT operations research classifies z > 3σ as "critical anomaly" - beyond this level, additional severity gradations don't change the response (investigate immediately).

See `docs/project_notes/research.md` for full citations.

**Alternatives Considered:**

- Keep uncapped z-scores, adjust downstream ranking -> Rejected: complicates interpretation and comparison
- Use log-scaled z-scores (e.g., `1 + log2(z)`) -> Rejected: adds complexity; cap is simpler and consistent with other signals
- Cap at different values per signal type -> Rejected: inconsistent; harder to reason about relative importance
- Normalize scores post-hoc -> Rejected: loses interpretability of individual signal weights
- Cap at 2.0 (major anomaly threshold) -> Rejected: too aggressive; 3.0 captures "critical" level

**Consequences:**

- ✅ Consistent weight range (0.5–3.0) across all signals
- ✅ Prevents any single signal type from dominating total scores
- ✅ Grounded in established 3-sigma statistical convention
- ✅ Easier to reason about relative signal importance
- ✅ Raw z-scores still visible in signal value for analyst review
- ❌ Extreme outliers (z=10 vs z=5) get same weight; differentiation only via value field
- ❌ May reduce sensitivity to truly exceptional size anomalies (mitigated by value transparency)

### ADR-007: Split signals.rs into Module Directory (2026-01-26)

**Context:**

- `signals.rs` grew to 1,947 lines (53% of codebase), with ~70% being tests
- Large files increase token count when working with AI assistants
- Finding specific detector code required scrolling through a massive file
- Adding new signals meant editing one increasingly unwieldy file

**Decision:**

- Refactor `signals.rs` into a `signals/` module directory with one file per detector
- Structure:
  - `signals/mod.rs` - Shared types (CommitContext, SignalDetector trait), helper functions, re-exports
  - `signals/test_helpers.rs` - Shared test utilities for all detector tests
  - One file per detector: `size_outlier.rs`, `off_hours.rs`, `mismatch.rs`, `first_time.rs`, `sensitive_path.rs`, `ownership.rs`, `time_gap.rs`, `binary_heavy.rs`, `merge_outlier.rs`
- Each detector file contains its struct, constants, SignalDetector impl, and tests
- Re-export all public items from `mod.rs` to maintain existing import paths

**Alternatives Considered:**

- Keep single file, use editor folding -> Rejected: doesn't reduce token count for AI tools
- Split only tests into separate files -> Rejected: still leaves large production code file
- Create submodules by signal category (size-based, time-based, etc.) -> Rejected: over-grouping; one file per detector is clearer

**Consequences:**

- ✅ Largest file reduced from 1,947 to 349 lines (ownership.rs)
- ✅ Each detector is self-contained and easy to find by filename
- ✅ Reduced token count when working on individual signals
- ✅ No API changes - existing imports continue to work
- ✅ Adding new signals = create file + register in mod.rs
- ❌ More files to navigate (11 vs 1)
- ❌ Shared test helpers require import from `crate::signals::test_helpers`
