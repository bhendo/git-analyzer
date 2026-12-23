# Key Facts Template

This file demonstrates the format for storing project constants, configuration, and frequently-needed **non-sensitive** information. Organize by category using bullet lists.

## ⚠️ SECURITY WARNING: What NOT to Store Here

**NEVER store passwords, API keys, or sensitive credentials in this file.** This file is typically committed to version control and should only contain non-sensitive reference information.

**❌ NEVER store:**

- Passwords or passphrases
- API keys or authentication tokens
- Service account JSON keys or credentials
- Database passwords
- OAuth client secrets
- Private keys or certificates
- Session tokens
- Any secret values from environment variables

**✅ SAFE to store:**

- Database hostnames, ports, and cluster names
- Client names and project identifiers
- JIRA project keys and Confluence space names
- AWS/GCP account names and profile names
- API endpoint URLs (public URLs only)
- Service account email addresses (not the keys!)
- GCP project IDs and region names
- Docker registry names
- Environment names and deployment targets

**Where to store secrets:**

- `.env` files (excluded via `.gitignore`)
- Password managers (1Password, LastPass, Bitwarden)
- Secrets managers (AWS Secrets Manager, GCP Secret Manager, HashiCorp Vault)
- CI/CD environment variables (GitHub Secrets, GitLab Variables)
- Platform credential stores (Kubernetes Secrets, Cloud Run)

## Format

Organize information into logical categories:

- GCP/Cloud configuration
- Database connection details (hostnames, ports, cluster names)
- API endpoints (URLs only, not credentials)
- Local development setup (ports, service names)
- Important URLs
- Service accounts and permissions (emails and roles, not keys)

Use bullet lists for simplicity and easy scanning.

## Tips

- Keep entries current (update when things change)
- Remove deprecated information after migration is complete
- Include both production and development details
- Add URLs to make navigation easier
- Use consistent formatting (same structure for similar items)
- Group related information together
- Mark deprecated items clearly with dates

### Old Ticket IDs

- IDs like ISSUE-018, SIG-017 and PERF-001 in the notes and in commit messages come from a work log kept until 2026-12-23. Read it with `git show fac0078:docs/project_notes/issues.md`; the bug log is `bugs.md` beside it
- Its open items are GitHub issues now: ISSUE-016 is #7, ISSUE-017 is #8, ISSUE-020 is #9, PERF-001 is #10, and SIG-013 to SIG-016 are #11 to #14

### CLI Flags

**Scan command flags:**
- `--repo` - Path to git repository (default: ".")
- `--since` - Lower bound for commit timestamps. Baselines shrink to the window, and `new_author` does not run
- `--until` - Upper bound for commit timestamps
- `--top` - Number of top suspicious commits (default: 200)
- `--threshold` - Minimum score for inclusion (default: 3.0); `0` lists every commit
- `--min-signal-kinds` - Different kinds of evidence a commit needs before it is reported (default: 2; `1` reports on the score alone; lowered with a warning when the active signals cover fewer kinds) (added 2026-12-21, ADR-010)
- `--first-commit-window` - First N commits treated as "first-time" (default: 3)
- `--aliases` - Path to alias file mapping identities
- `--ci-allowlist` - Path to CI/bot email allowlist
- `--sensitive-paths` - Path to custom sensitive path patterns
- `--output` - Output file path (stdout if omitted)
- `--actor-top-commits` - Top N suspicious commits per actor profile (default: 5)
- `--actor-ranking` - Actor ranking metric: "total_score" or "max_commit_score" (default: "total_score")
- `--all-branches` - Scan all branches and refs instead of just HEAD. Cherry-picked copies of a change are then scored once; a copy must have the same content as its original (ADR-011)
- `--keep-copies` - With `--all-branches`, score every copy separately (added 2026-12-21)
- `--no-merge-diff` - Do not compute what each merge commit itself introduced; merges then show no files (use with git older than 2.36, a read-only repository, or when re-merging is too slow)
- `--no-progress` - Disable progress bar output
- `--enable-signal <NAME>` - Run only specified signals (can repeat, whitelist mode)
- `--disable-signal <NAME>` - Disable specific signals (can repeat, blacklist mode)
- `--list-signals` - List available signal detectors and exit

### Actor Aggregation

**Key design decision**: Actors are identified by **author email**, not committer email.

- Author = who wrote the code (set at commit creation)
- Committer = who last applied the commit (changes on rebase, cherry-pick, etc.)

Rationale: Security analysis focuses on "who wrote the suspicious code" rather than "who pushed it". The `author_committer_mismatch` signal separately tracks when these differ.

See `docs/anomaly_signals.md` "Actor Aggregation" section for full details.

### Anomaly Signals

See `docs/anomaly_signals.md` for the complete signal reference.

**Implemented (14 signals):**
- `size_outlier` - Statistical outliers in commit size metrics
- `off_hours` - Commits during unusual hours for the actor
- `author_committer_mismatch` - Author/committer identity differences
- `first_time_large_change` - Large commits from new contributors
- `sensitive_path` - Commits touching CI/CD, credentials, build files, dependency manifests, editor task files; rarity judged against the repository since 2026-12-21 (ADR-012); a category's first edit counts as an outsider's once the history is 30 days old, since 2026-12-22 (ISSUE-018)
- `file_ownership_anomaly` - Commits in directories the actor had not touched before that commit
- `author_committer_time_gap` - Large gap between author and committer timestamps
- `binary_heavy` - Commits with high ratio of binary files
- `merge_size_outlier` - Merge commits whose own content (not the merged branch's) is unusually large
- `message_anomaly` - Commits with unusual message patterns (short, generic, length deviation)
- `unsigned_commit_anomaly` - Unsigned commits from identities that normally sign (added 2026-12-18)
- `commit_older_than_parent` - Commits dated more than a day before their own parent (added 2026-12-21)
- `tag_only_commit` - Tags pointing at a commit on no branch (added 2026-12-21)
- `new_author` - Adds weight to other evidence when the author first appeared within 30 days; never fires alone; does not run with `--since` (added 2026-12-21)

**Kinds of evidence** (a commit needs two to be reported, ADR-010): size, content, target, location, identity, signing, dates, timing, message, refs, tenure. `git-analyzer scan --list-signals` shows each signal's kind.

### Signals Module Structure

The signals code lives in `src/signals/` as a module directory (see ADR-007):

**Core files:**
- `src/signals/mod.rs` - SignalDetector trait (`name()`, `description()`, `kind()`, `detect()`, and the optional `corroborates()` and `applies_to_copies()`), `SignalKind`, CommitContext and CommitPosition structs, shared helpers, `default_detectors()` factory, `DetectorRegistry` struct
- `src/signals/test_helpers.rs` - Shared test utilities (make_commit, make_baseline, etc.)

**Detector files (one per signal):**
| Signal | File | Key Constants |
|--------|------|---------------|
| `size_outlier` | `src/signals/size_outlier.rs` | `MIN_SIZE_ZSCORE` |
| `off_hours` | `src/signals/off_hours.rs` | `OFF_HOURS_RATIO`, `MIN_COMMITS_FOR_HOUR_SIGNAL` |
| `author_committer_mismatch` | `src/signals/mismatch.rs` | (none) |
| `first_time_large_change` | `src/signals/first_time.rs` | `MIN_FIRST_COMMIT_ZSCORE` |
| `sensitive_path` | `src/signals/sensitive_path.rs` | (uses SensitivePathConfig) |
| `file_ownership_anomaly` | `src/signals/ownership.rs` | `OWNERSHIP_DIR_DEPTH`, `UNFAMILIAR_THRESHOLD`, `MIN_COMMITS_FOR_OWNERSHIP` |
| `author_committer_time_gap` | `src/signals/time_gap.rs` | `TIME_GAP_THRESHOLD_SECS` |
| `binary_heavy` | `src/signals/binary_heavy.rs` | `BINARY_HEAVY_THRESHOLD`, `MIN_FILES_FOR_BINARY_SIGNAL` |
| `merge_size_outlier` | `src/signals/merge_outlier.rs` | `MERGE_SIZE_WEIGHT_BONUS` |
| `message_anomaly` | `src/signals/message_anomaly.rs` | `MIN_MESSAGE_LENGTH`, `GENERIC_LARGE_COMMIT_ZSCORE`, `MIN_MESSAGE_LENGTH_ZSCORE`, `MIN_COMMITS_FOR_LENGTH_SIGNAL` |
| `unsigned_commit_anomaly` | `src/signals/unsigned.rs` | `SIGNED_RATE_THRESHOLD`, `MIN_COMMITS_FOR_SIGNING_SIGNAL` |
| `commit_older_than_parent` | `src/signals/older_than_parent.rs` | `OLDER_THAN_PARENT_TOLERANCE_SECS`, `LONG_BACKDATE_DAYS` |
| `tag_only_commit` | `src/signals/tag_only.rs` | (none; tags come from `src/refs.rs`) |
| `new_author` | `src/signals/new_author.rs` | `NEW_AUTHOR_DAYS`, `VERY_NEW_AUTHOR_DAYS` |

`sensitive_path` also has `OUTSIDER_SHARE`, `OUTSIDER_MAX_EDITS`, `OCCASIONAL_SHARE`, `OCCASIONAL_MAX_EDITS`; its default patterns are `DEFAULT_PATTERNS` in `src/sensitive_paths.rs`.

**Adding a new signal:**
1. Create `src/signals/new_signal.rs` with detector struct + SignalDetector impl + tests. Choose its `kind()` by asking which existing signals fire with it for one ordinary reason; those share a kind
2. Add `mod new_signal;` to `src/signals/mod.rs`
3. Add `pub use new_signal::NewSignalDetector;` to re-exports
4. Register in `default_detectors()` function
5. Update the detector counts in the registry tests in `src/signals/mod.rs`
6. Add a case to `tests/e2e.rs` so the signal is exercised through both scanner passes. Unit tests build baselines by hand, including ones the scanner never produces: two signals passed theirs and fired on no real commit
7. Run `uv run eval/known_bad.py run` before and after, and compare the two (see "Known-Bad Evaluation")

### Other Source Files (updated 2026-12-18)

- `src/git_log.rs` - Spawns `git log`, parses the stream, resolves rename notation (`rename_destination`); `LogOptions` carries repo, date bounds, `all_branches`, `merge_diff`
- `src/signature.rs` - Reads signature kind and claimed key from raw commit headers through a `git cat-file --batch` process (`SignatureProbe`); unverified (ADR-009)
- `src/scanner.rs` - Two-pass orchestration; `scan_git_log` attaches signature data to each commit and, on the scoring pass, the newest parent's commit date
- `src/copies.rs` - Recognises cherry-picked copies under `--all-branches`: candidates by key (`copy_key`), confirmed by content (`content_fingerprints`, `CopyIndex::confirm`) (ADR-011)
- `src/refs.rs` - Finds tags that point at commits on no branch (`git for-each-ref`, `git rev-list`)
- `tests/e2e.rs` - End-to-end tests: build a real repository with git, run the built binary, assert on the JSON report. Git runs with user config switched off

### Report Schema

- Current `schema_version`: `mvp-006` (2026-12-21)
- Added in `mvp-006`: `scan.min_signal_kinds`, `scan.collapse_copies`, `stats.held_back_count`, `stats.copy_commits`, `suspicious[].signal_kinds`, `suspicious[].copy_of`, `suspicious[].copies`. `sensitive_path` values changed from `touch_rate=` to `category= prior_edits= repo_prior_edits=`
- Added in `mvp-005`: `scan.merge_diff`, `stats.signed_commits`, `stats.unparsed_numstat_lines`, `suspicious[].committer_ts`, `suspicious[].signature {kind, key}`
- Full field list: `docs/mvp-001.md`

### Runtime Requirements

- `git` on PATH; 2.36 or newer for merge diffs (otherwise pass `--no-merge-diff`)
- Merge diffs write temporary objects under `.git/objects`, so scan a clone, not a read-only or evidence copy

### Git Commands the Tool Runs (updated 2026-12-21)

All read the repository; none checks out, fetches or writes refs.

- `git log --numstat -M --diff-merges=remerge ...` - twice per scan (writes temporary objects for merge diffs)
- `git cat-file --batch` - one process per pass, for signatures and parent commit dates
- `git for-each-ref` and `git rev-list --tags --not --branches --remotes` - once per scan, for `tag_only_commit`
- `git diff-tree --stdin --root -p -U0 -M --full-index --no-color --no-ext-diff --no-textconv` piped into `git patch-id --stable` - once per scan with `--all-branches`, over commits that look like copies of one another

### Parsing and Testing Gotchas (2026-12-23)

Lessons of fixed bugs that the code alone does not show.

- Never cut text from a repository at a byte index: a multibyte character across the cut panics and ends the scan
- `git log --numstat` prints no files for a merge unless `--diff-merges=remerge` is passed. For a merge of three or more parents git prints a notice on stdout in place of the diff, and the parser must not count it as a lost row
- Sensitive patterns are tried against the whole path and the bare file name only. A pattern with a directory in it needs a `*/` twin and a nested test case
- A feature that skips scoring for some commits needs a test with a commit forged to qualify. Whoever forges a commit chooses its author, dates, subject, files and line counts
- A rule that reads the whole history needs a `--since` test, and the test must check the weight, not only that the signal fired

### Known-Bad Evaluation (added 2026-12-21)

- `eval/known_bad.toml` - Public repositories with a commit documented as malicious or forged. Each case has the repository URL, a pinned commit, and labelled commits with role and source. Since 2026-12-21 (ISSUE-019): 21 cases, 107 labelled commits, 11 incidents
  - One history each: event-stream, xz (12 commits), thegreatsuspender, minimap, php-src (slow tier), colors, aws-toolkit-vscode (slow tier), reviewdog-action-setup, trivy-action (75 commits)
  - Campaigns: megalodon (7 histories; tiledesk-dashboard is slow tier), forcememo (5 histories, one organisation)
  - `incident` groups cases of one campaign; the run's summary counts by incident
  - `tag` on a commit (trivy-action, reviewdog-action-setup): the commit is on no ref today. The script fetches it by hash and points that tag at it in the cache, so the case is scanned in the attack's ref state, rebuilt from the published list. Both cases run with `--all-branches` only (`head = false`)
  - A case added on 2026-12-21 qualifies only if its commit is still served, sits in the pinned history (or under a rebuilt tag), and the default branch no longer carries an attacker's change. colors is the stated exception: the pin still has the maintainer's own sabotage, which prints and does not infect
  - Results: as the repositories are today, 17 of 31 labelled commits reported, in 3 of 9 incidents (14 of 31 before ISSUE-018 on 2026-12-22; the three gained are Megalodon commits). With the hijacked tags rebuilt, 76 of 76. Never add the two
- `eval/known_bad.py` - Clones each case bare into `target/known-bad/` (one branch, unless the case is scanned with every branch), points it at the pin, runs the analyzer at default settings and with `--threshold 0`, and prints for every labelled commit its score, signals and position in the report (or, if not reported, its rank among all commits), plus how many commits were reported
  - `uv run eval/known_bad.py run` (18 fast cases, about 20 seconds), `--slow` adds php-src (about 12 minutes) and two half-minute cases, `--case NAME` runs one case whatever its tier, `--out FILE` saves the numbers, `--bin PATH` tests another build
  - A repository that can no longer be cloned is printed as UNAVAILABLE and the run goes on. A labelled commit the remote no longer serves is printed as not in this history
  - `uv run eval/known_bad.py compare BEFORE.json AFTER.json` shows what moved
- `eval/results/` - Saved runs. Hashes, scores, signal names and counts only: no names or emails. Current baseline: `2026-12-22-first-edit-bonus.json`
- It reports; it does not assert. A missed labelled commit is a result, not a test failure
- **Safety rule**: these repositories are only ever cloned bare and read through git and the analyzer. Never check one out, build it, or open its files. The Octopus Scanner repositories are left out because their trees still hold the malware, and so is any repository whose default branch still carries malware an attacker pushed
  - Since ISSUE-019 the rule is read as being about the default branch and the pin. Two caches go further than the first five did: in `trivy-action.git` and `reviewdog-action-setup.git` the rebuilt tags (76 in all) point at the attackers' commits, whose trees hold a working secret stealer. HEAD is a clean commit in both. To back this out, remove the two cases from the manifest and delete the two caches
- **Gotcha**: bare-cloning a local clone copies only its local branches, so an `--all-branches` run then sees fewer commits (xz: 4,521 instead of 4,817). The script clones from the URL; `refs_fingerprint` in the results identifies the ref set an all-branches run saw
- Do not tune weights or thresholds to make a labelled commit cross the line. The set is 107 commits but 11 incidents, and 87 of the commits come from three campaigns; report what did not move
- Fix a new label before running the analyzer on it, and keep it whatever it scores. A label's source must name the commit by hash (the ForceMemo cases are the stated exception)

