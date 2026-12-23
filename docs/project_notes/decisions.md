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

**Not built (as of 2026-12-23):** the scanner still makes the two passes ADR-001 describes. The work is planned in #10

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
- ✅ `CommitSnapshot` enables memory-efficient buffering for single-pass scanning (#10)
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

### ADR-008: One size_outlier Signal Per Commit (2026-12-18)

**Context:**

- ADR-006 capped every signal's weight at 3.0 so that no signal type dominates the score
- The cap is per emitted signal, and `size_outlier` emitted one signal per metric (additions, deletions, files_changed), so size alone could still contribute up to 9.0
- In real scans most reported commits crossed the 3.0 threshold on `size_outlier` alone, and a large commit outranked a small commit that tripped several unrelated signals
- With merge content now visible (`--diff-merges=remerge`), a large merge would also be counted by both `size_outlier` and `merge_size_outlier`

**Decision:**

- `size_outlier` emits at most one signal per commit, weighted `min(largest z-score, 3.0)`
- The signal's `value` lists every outlier metric with its raw z-score
- `size_outlier` skips merge commits; `merge_size_outlier` covers them
- This revises ADR-006: the 3.0 cap now bounds what size contributes per commit, not per metric
- Default `--threshold` stays at 3.0

**Alternatives Considered:**

- Keep three signals and lower the per-signal cap to 1.0 -> Rejected: a commit extreme on one metric would score like a mild one
- Sum the three z-scores and cap the total -> Rejected: same result as the max for large commits, harder to explain
- Raise the default threshold above 3.0 -> Deferred: changes how many commits every existing user sees; documented as an option instead

**Consequences:**

- ✅ Size can no longer outrank a commit with several corroborating signals
- ✅ A merge is counted by one size detector, not two
- ✅ All outlier metrics remain visible in the signal value
- ❌ Size alone still reaches exactly 3.0, the default threshold, so a z ≥ 3 commit is still reported on size alone. Use `--threshold 3.5` to require a second signal
  - Revised 2026-12-21 by ADR-010: a commit now needs two kinds of evidence, so size alone is no longer reported and the `--threshold 3.5` advice is withdrawn
- ❌ Scores are not comparable with reports from schema `mvp-004` and earlier

### ADR-009: Signature Data From Raw Commit Headers, Unverified (2026-12-18)

**Context:**

- Author and committer name and email are self-declared; every baseline is keyed on them
- A signature is the only commit field an impostor cannot copy, so the tool needs to know which commits are signed and with which key
- `git log`'s `%G?` is unreliable for this: without an allowed-signers file it reports SSH-signed commits as unsigned (and prints an error per commit), and it runs gpg for every PGP-signed commit
- The analyst usually has none of the signers' public keys, so verification is not possible inside the scan anyway

**Decision:**

- Read each commit's raw object through one long-lived `git cat-file --batch` process that runs beside `git log`, and parse the `gpgsig` / `gpgsig-sha256` header (`src/signature.rs`)
- Report `signature {kind, key}` on every reported commit: kind is `none`, `ssh`, `pgp`, `x509` or `other`; key is the SSH public key (`<type> <base64>`) or the 16-hex PGP issuer key ID
- Nothing is verified. The report, the docs and the signal say so
- Track signing counts two ways: per author (are commits under this email normally signed?) and per committer (does whoever commits under this email normally sign?), because the committer is who creates the signature
- `unsigned_commit_anomaly` uses both rates

**Alternatives Considered:**

- `%G?` / `%GK` in the log format -> Rejected: wrong for SSH signatures, slow for PGP, depends on the local keyring and gpg
- Switch the main stream to `--pretty=raw` and parse headers there -> Rejected: a parser rewrite for the same information
- A first pass collecting the set of signed SHAs -> Rejected: per-commit storage, against ADR-001
- Verify signatures against a supplied key set -> Deferred: needs key distribution; the analyst can verify the few commits that matter with git

**Consequences:**

- ✅ Works for SSH, PGP and X.509 signatures with no keyring, no gpg and no allowed-signers file
- ✅ Keeps the streaming design; a full scan of a generated 30,000-commit repository went from 1.54s to 1.56s
- ✅ The claimed key lets an analyst group an identity's commits by key and spot the odd one
- ❌ Unverified: a forged commit can embed any key, so a matching key is a lead, not proof
- ❌ One extra git process per pass
- ❌ X.509 signatures report no key

### ADR-010: Report a Commit Only on Two Kinds of Evidence (2026-12-21)

**Context:**

- A commit was reported when its summed score reached `--threshold` (3.0). ADR-008 left one size signal able to reach exactly that, and deferred raising the threshold because it changes what every user sees
- First runs against known-malicious history (see `research.md`, 2026-12-21) showed what the sum rewards: 172 of xz's 3,207 commits were reported, 77 of them with a size signal
- Signals of one kind fire together for one ordinary reason. Summing them counts one fact twice

**Decision:**

- Every detector declares a kind of evidence: size, content, target, location, identity, signing, dates, timing, message, refs or tenure (`SignalKind`, `SignalDetector::kind`)
- When the active signals cover fewer kinds than `--min-signal-kinds` (a scan with `--enable-signal`, for instance), the requirement is lowered to what they can reach, with a warning
- A commit is reported when its score is at least `--threshold` **and** its signals span at least `--min-signal-kinds` kinds (default 2)
- `--threshold` stays at 3.0. `--threshold 0` still lists every commit. `--min-signal-kinds 1` restores the old rule
- The report gains `suspicious[].signal_kinds`, `scan.min_signal_kinds` and `stats.held_back_count`
- This revises ADR-008: its "use `--threshold 3.5` to require a second signal" advice is replaced by the kinds rule

**Alternatives Considered:**

- Raise the threshold to 3.5 -> Rejected: on xz it drops two of the three labelled commits the kinds rule reports (the second payload commit at 3.0 and the Landlock commit at 3.34)
- Count distinct signals instead of kinds -> Rejected: a newcomer's one large commit fires two size signals, and that is one fact
- One kind for identity and dates together ("provenance") -> Built first, then rejected the same day
  - For: an applied patch or cherry-pick shows both (someone else committed it, later) for one reason, and the grouping held back more: xz 146 reported against 158, php-src 4,986 against 5,833 (measured before the signing split below, which added one)
  - Against: it held back a planted commit in the shape of a rewritten history (a commit that copies the author name, author date and subject line of a real commit by a one-time contributor, carries different file changes, and was committed 120 days later under a committer email the repository has never seen; score 4.5). The tool reported that commit before this ADR
  - The evidence is thin: one planted commit, not a real attack. The cost of the split is measured: 847 more reports in php-src and 12 in xz (848 against today's rule, with the signing split). 12 real xz commits have the same two signals and nothing else, all committed by the maintainer: ten are single-commit contributors' patches applied 1 to 10 weeks later, one waited 16 weeks, and one was authored under the attacker's identity and committed 29 weeks later
  - Cherry-picks inside a scan are handled by ADR-011, not by this rule
- One kind for the committer and the missing signature ("identity") -> Built, then split before merge
  - For: when someone else commits an author's work, the author's signature is gone for the same reason
  - Against: found in review. A small unsigned commit in the name of an author who always signs, committed by an identity the repository has never seen, scores 3.0 on `author_committer_mismatch` and `unsigned_commit_anomaly`. The tool reported it before this ADR and held it back with one kind
  - `unsigned_commit_anomaly` is now its own kind, "signing". Measured cost: one more report in php-src (5,834 against 5,833) and none in the other four histories
  - The measure is weak: few authors in these five histories sign, so they say little about a project where everyone does
- Lower the threshold to 2.5 with two kinds -> Not adopted. It reports the event-stream payload, but the report grows past its old size (xz 226 against 172, php-src 8,083 against 6,033), and that commit and the first forged php-src commit both score exactly 2.5. Nine labelled commits are too few to set a default by
- Put `sensitive_path` and `file_ownership_anomaly` in one kind -> Rejected: it would hold back 206 more commits on php-src and one on xz, and their co-firing is the outsider-edits-CI case the tool is for

**Consequences:**

- ✅ Reported commits fell on every history measured except event-stream: xz 172 → 158, xz all branches 622 → 205 (with ADR-011), minimap 101 → 85, thegreatsuspender 72 → 63, php-src 6,033 → 5,834
- ✅ No labelled commit that was reported before is lost. Two planted attack-shaped commits are reported, with and without `--all-branches`; both shapes are regression tests in `tests/e2e.rs` (the test's rewritten commit borrows an established author's name, a stronger case than the one measured). So is the unsigned commit by an unknown committer that review found
- ❌ A commit with one strong kind of evidence is no longer reported by default, however high it scores. In the four small test histories that is 85 commits: 66 on `size_outlier` alone, 17 on `author_committer_time_gap` alone. `stats.held_back_count` says how many; `--min-signal-kinds 1` shows them
- ❌ A patch applied weeks later by a maintainer is still reported
- ❌ A commit with the metadata and the exact content of an older commit is a copy under `--all-branches` and loses these signals (ADR-011). One that only matches in files and line counts is not
- ❌ The assignment of signals to kinds is a judgment, tested on five histories and three planted commits. It was wrong twice in one day, each time by grouping two signals that an attack shape has and nothing else has. Before grouping two signals, plant a commit with only those two
- ❌ A new identity's commit that adds the first file in a sensitive category is not reported (ISSUE-018), and neither is one from an identity whose first commit was backdated (#8)
  - Revised 2026-12-22: the first of the two is reported in a history more than 30 days old (ISSUE-018, see ADR-012). The second stands
- ❌ Reports are not comparable with schema `mvp-005` and earlier

### ADR-011: Recognise Cherry-Picked Copies Under --all-branches (2026-12-21)

**Context:**

- With `--all-branches` a change appears once per branch it was cherry-picked to. Each copy was scored as a separate commit, counted again in its author's baselines, and flagged for the different committer and later commit date that a cherry-pick has by design
- On xz this was most of the output: 622 commits reported of 4,817, 426 of them off the main branch
- ADR-001 forbids per-commit storage, and commits arrive newest first, so a copy is seen before its original

**Decision:**

- With `--all-branches`, the baseline pass records a 64-bit key per commit: author name, author email, author date, subject line, and each file's path with its added and deleted line counts (`src/copies.rs`). Merges and commits without file changes get no key
- Commits that share a key are only candidates. Between the passes their content is compared: `git diff-tree --stdin -p -U0` piped into `git patch-id --stable`, over the candidates only. A commit is a copy of the oldest commit in its group with the same fingerprint
- A candidate with other content, or one that could not be fingerprinted, is scored in full as a commit of its own. If the comparison cannot run, the scan stops and names `--keep-copies`
- A copy does not count again in author-keyed baselines. It still counts for the committer's signing habits and for directory first-touch
- A copy is scored only by detectors that declare `applies_to_copies`: `unsigned_commit_anomaly` (on the committer's signing habit only), `commit_older_than_parent`, `tag_only_commit`. In the report it carries `copy_of`; the original carries `copies`
- `--keep-copies` turns all of this off

**Revised the same day, before merge:**

- The first version recognised a copy by the key alone and rejected `git patch-id` as needing full diffs for every commit
- Review found the hole: whoever forges a commit chooses its author, dates, subject, files and line counts. A side-branch commit with a real commit's metadata, two different lines in a workflow file and an unknown committer 60 days later scored 0 as a "copy" and 5.05 on three kinds with `--keep-copies`. A binary file has no line counts at all
- The cost objection does not hold for candidates only: on xz, 2,531 of 4,817 commits share a key with another, and comparing them takes about 0.6 seconds
- Context lines are left out of the diff (`-U0`) because a cherry-pick onto another branch has other lines around the change. With the default three lines of context 107 of xz's 1,379 key matches differ; with none, 25 do, and those 25 add or remove different lines

**Why this does not break ADR-001:**

- During the baseline pass one small map entry per commit is kept (a 64-bit key, a flag and the commit's hash). Afterwards only the hashes of commits that share a key remain. No commit data is stored
- It exists only with `--all-branches`. A HEAD-only scan keeps nothing per commit, as before
- This is still a relaxation of ADR-001 for that mode, accepted for what it removes

**Alternatives Considered:**

- Skip copies entirely -> Rejected: a forged commit can copy a real commit's metadata. A copy must still be scored on what is its own
- Leave the file changes out of the key -> Rejected: the Trivy tag hijack kept identity, dates and message and changed the files. With paths and line counts in the key such a commit is not even a candidate
- Use `git patch-id` for every commit -> Rejected: needs full diffs for every commit. Used for candidates only (see the revision above)
- Use blob hashes from `--raw` -> Rejected: a cherry-pick onto a different base produces different blobs
- Trust the key and document the forgery as a limit -> Built first, then rejected: the tool before this ADR reported that forgery, and the attacker controls the match

**Consequences:**

- ✅ xz, every branch: 1,358 copies recognised. The same build reports 597 commits with `--keep-copies` and 205 without, against 158 for a HEAD-only scan. Before the day's changes it reported 622
- ✅ The xz payload update that sits on two branches is reported once, on its older commit
- ✅ A commit that only looks like a copy in `git log` is scored in full. Forged text and binary look-alikes are regression tests in `tests/e2e.rs`
- ❌ 25 xz commits share a key with an older commit and change other lines: backports on release branches, adapted to the older code. 21 are scored in full; the other 4 repeat one of those and are its copies. 10 are reported. Each has the later commit date of a backport (`author_committer_time_gap`) and one more kind of evidence: a build file in five, an unusual hour in three, a different committer in three, size in one
- ❌ The original can be the commit on a release branch, not the one on the main branch, when both were made at about the same time
- ❌ A commit with the metadata and the exact content of an older commit is a copy whoever made it, and its committer and commit date are not scored
- ❌ An actor's `total_commits` counts changes, not commits, in this mode
- ❌ One more pair of git processes per scan in this mode. Timed on xz only (about 0.6 seconds for 2,531 candidates), not on a large history
- ❌ Telling two binary files apart relies on `git patch-id` reading the content hashes of a binary change. Tested on git 2.54 only; the tool's floor is 2.36, and whether older versions do the same was not checked

### ADR-012: Judge Sensitive-File Rarity Against the Repository (2026-12-21)

**Context:**

- `sensitive_path` added a rarity bonus when the actor's own share of commits touching sensitive files was low
- A new identity whose few commits all touch such files has a high share, so the commits most worth a look got no bonus. Measured: the event-stream attacker (7 of 16 commits on `package.json`) scored 0.5, rank about 200 of 322; a planted single-commit bot adding a workflow to xz scored 1.0, rank 717 of 3,208

**Decision:**

- The bonus asks whether the actor is one of the people who normally edit that category of file in this repository, counting only earlier commits: +1.0 under 5% of the category's earlier edits and fewer than 10 of them; +0.5 under 10% and fewer than 20; none when nobody edited the category before
- Counts are kept per category (CI, dependencies, credentials, build scripts, editor tasks), so a regular editor of the dependency file is still an outsider to CI
- The default pattern list gains build files (`configure.ac`, `*.m4`, `CMakeLists.txt`, `*.cmake`, `Makefile.am`, `meson.build`, `build.gradle*`, `pom.xml`, `build.xml`, `setup.py`, `build.rs`, `*.config.{js,cjs,mjs,ts}`), action definitions (`action.yml`, `action.yaml`, `.github/actions/*`) and a new `editor_task` category (`.vscode/tasks.json`)

**Alternatives Considered:**

- Share alone, without the count cap -> Rejected: in a repository with hundreds of contributors everyone's share is under 5%, so everyone would get the bonus
- Keep the actor's own rate as a second condition -> Not built. The own rate is what gave the bonus to prolific maintainers with dozens of earlier edits and withheld it from the newcomer. Replacing it took xz from 172 to 165 commits at 3.0
- Add the Anomalicious file-extension list or `nbproject/*` -> Rejected: chosen to fit one malware family

**Consequences:**

- ✅ event-stream payload: 0.5 → 1.5 on this signal (2 of the repository's 129 earlier `package.json` edits were the attacker's)
- ✅ The xz commit that broke the Landlock check now carries `sensitive_path` (it edits `configure.ac` and `CMakeLists.txt`) and is reported
- ❌ The wider list costs reports in projects that edit build files constantly: xz went from 165 to 199 commits at 3.0 on the list alone
- ❌ "Earlier" follows `git log` order, like the rest of the tool

**Revised 2026-12-22 (ISSUE-018): a category's first edit is an outsider's edit once the project is set up**

- The decision above gave no bonus "when nobody edited the category before". That case was meant for project setup, and it also covered the first workflow added to a repository of any age. Three of the seven Megalodon commits in the known-bad test are that: an invented bot identity adds the repository's first workflow, scores 2.0 and is not reported, while the three that replaced an existing workflow score 3.0 and are
- Now: no bonus for a category's first edit only while the project is being set up, which is the first 30 days after the history's first commit, by author date. After that the first edit gets the +1.0 outsider bonus. The 30 days are `new_author`'s founder window and the 1.0 is the existing outsider bonus; neither number was chosen on the labelled set, and the gap was written down from the code on 2026-12-21, before the Megalodon labels existed
- A scan with `--since` treats the history start as unknown and gives a first edit no bonus, as before. Without this the first edit inside a window would count as the first ever, even from a regular editor whose edits are older than the window
- Alternatives considered:
  - Give the bonus only when the actor is also new -> Rejected: that is what `new_author` already adds, and it would weigh one fact twice
  - Read the commit date, or the later of the two dates -> Not built. Author dates are what the history start and `new_author` read. A backdated author date avoids the bonus and leaves a date gap that another signal reads (e2e test)
- Consequences:
  - ✅ The three first-workflow Megalodon commits go from 2.0 to 3.0 and are reported. As the repositories are today the known-bad test reports 17 of 31 labelled commits, in 3 of 9 incidents (was 14 of 31, in the same 3)
  - ✅ The cost is bounded: only the oldest edit in each of the five categories can be a first edit
  - ❌ Honest first edits get the bonus too. On the 21 test histories 21 honest commits gained weight, 12 of them already reported, and two are newly reported: event-stream's first `.travis.yml` (2012) and php-src's first test certificates (2006)
  - ❌ A project less than 30 days old is unchanged: the Megalodon commit in esp-wiz-toe stays at 1.0
  - ❌ The three recovered commits sit exactly on 3.0, at the bottom of their reports

