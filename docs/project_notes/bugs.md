# Bug Log Template

This file demonstrates the format for logging bugs and their solutions. Keep entries brief and chronological.

## Format

Each bug entry should include:
- Date (YYYY-MM-DD)
- Brief description of the bug/issue
- Solution or fix applied
- Any prevention notes (optional)

Use bullet lists for simplicity. Older entries can be manually removed when they become irrelevant.

## Example Entries

### 2025-01-15 - Docker Architecture Mismatch
- **Issue**: Container failing to start with "exec format error"
- **Root Cause**: Built on ARM64 Mac but deploying to AMD64 Cloud Run
- **Solution**: Added `--platform linux/amd64` to docker build command
- **Prevention**: Always specify platform in Dockerfile and build scripts

### 2025-01-20 - Cloud Scheduler HTTPS Requirement
- **Issue**: Cloud Scheduler jobs failing with "URL must use HTTPS"
- **Root Cause**: Forgot Cloud Run URLs require HTTPS by default
- **Solution**: Updated all scheduler job URLs from http:// to https://
- **Prevention**: Remember GCP services enforce HTTPS; check URLs in infrastructure code

### 2025-01-22 - Database Connection Pool Exhaustion
- **Issue**: API returning 500 errors under load
- **Root Cause**: Connection pool size too small (default 5)
- **Solution**: Increased pool_size to 20 and max_overflow to 10 in SQLAlchemy config
- **Prevention**: Load test APIs before production deployment

## Entries

### 2026-12-18 - file_ownership_anomaly Never Fired
- **Issue**: The signal fired on 0 commits in every real scan, although its unit tests passed
- **Root Cause**: Pass 1 recorded every directory of every commit, including the commit later scored, so no directory was ever unfamiliar
- **Solution**: Baseline stores directory -> SHA of the actor's earliest commit there; unfamiliar only when the scored commit is that commit; the 5-commit minimum counts earlier commits
- **Prevention**: `tests/e2e.rs` runs both passes against a real repository; detector unit tests alone hand-build baselines the scanner cannot produce

### 2026-12-18 - merge_size_outlier Never Fired
- **Issue**: Merge commits always showed 0 files, so the signal never fired and content added in a merge was invisible to every path-based signal
- **Root Cause**: `git log --numstat` prints no file rows for merge commits by default
- **Solution**: Added `--diff-merges=remerge` (what the merge itself introduced); `--no-merge-diff` restores the old behaviour
- **Prevention**: `tests/e2e.rs` plants a merge carrying its own file and a conflicted merge

### 2026-12-18 - Panic on Multibyte Commit Message
- **Issue**: Scan aborted with "byte index 30 is not a char boundary" and produced no report
- **Root Cause**: `truncate_message` sliced the message at byte 30; a multibyte character across that byte panics
- **Solution**: Back the cut up to a character boundary
- **Prevention**: Never byte-slice text from a repository; unit test covers every cut point, e2e test plants such a message

### 2026-12-18 - Renamed Paths Parsed as "{old => new}"
- **Issue**: Renamed files were recorded under strings like `src/{a => b}/f.rs`, so a rename into a sensitive path was not matched and directory tracking saw junk directories
- **Root Cause**: Rename detection is on by default in `git log --numstat`, and the path column was used as-is
- **Solution**: `rename_destination` in `src/git_log.rs` resolves the notation to the destination path; `-M` is passed explicitly
- **Prevention**: Unit tests for each form including empty sides; e2e test renames a file into `.github/workflows/`

### 2026-12-18 - off_hours Used Local Hour While Labelled UTC
- **Issue**: Signal value said `utc_hour=` and the docs said UTC, but the hour was taken in the commit's own offset
- **Root Cause**: `parse_hour` read `.hour()` from the parsed timestamp without converting to UTC
- **Solution**: Convert to UTC first
- **Prevention**: Test asserts the hour for timestamps with non-zero offsets

### 2026-12-18 - One Unparseable numstat Row Aborted the Scan
- **Issue**: Any row under a commit that was not `additions<TAB>deletions<TAB>path` returned an error and ended the scan
- **Root Cause**: The parser used `?` on every column of every row
- **Solution**: Skip such rows, count them in `stats.unparsed_numstat_lines`, and warn on stderr
- **Prevention**: Check `stats.unparsed_numstat_lines` is 0 after a scan; a non-zero value means some file changes were not scored

### 2026-12-18 - Three-Parent Merges Raised a False Unparsed-Row Warning
- **Issue**: A merge with three or more parents added 1 to `stats.unparsed_numstat_lines` and printed the "could not be parsed" warning
- **Root Cause**: `git log --diff-merges=remerge` prints "Skipping remerge-diff for octopus merges." on stdout in place of a diff, and the parser counted it as a lost row
- **Solution**: Rows under a merge with more than two parents are not counted as unparsed when merge diffs are on; the merge shows no files
- **Prevention**: `tests/e2e.rs` builds a three-branch merge and asserts the counter stays 0

### 2026-12-21 - A Forged Commit Could Pass as a Cherry-Picked Copy
- **Issue**: With `--all-branches`, a commit given the author, author date, subject, files and line counts of a real commit was taken for its copy and scored 0. With `--keep-copies` the same commit scored 5.05 on three kinds. Found in review, before the copy feature was merged
- **Root Cause**: Copies were recognised by a key of metadata and line counts only. Whoever forges a commit chooses all of those, and a binary file has no line counts
- **Solution**: A shared key only makes commits candidates. Between the passes their content is compared (`git diff-tree -U0 | git patch-id --stable`), and only equal content makes a copy (ADR-011, revised)
- **Prevention**: `tests/e2e.rs` forges a text change and a binary file with a real commit's metadata and counts, next to real cherry-picks of both. When a feature skips scoring for some commits, test it with a commit built to qualify

### 2026-12-21 - A Scan Limited to One Kind of Signal Reported Nothing
- **Issue**: `--enable-signal sensitive_path --threshold 1` returned `suspicious_count: 0`, with every match counted as held back and no warning. Found in review
- **Root Cause**: The new default `--min-signal-kinds 2` was applied whatever detectors were active
- **Solution**: The requirement is capped at the number of kinds the active signals can reach, with a warning on stderr. `scan.min_signal_kinds` records the value applied
- **Prevention**: `tests/e2e.rs` runs a one-signal scan and checks the report is not empty

### 2026-12-21 - --since Made a Returning Author Look New
- **Issue**: With `--since`, `new_author` fired on an author whose first commit was older than the window. Found in review
- **Root Cause**: The scan sees only the window, so every author's first commit appeared to be inside it
- **Solution**: `new_author` does not run with `--since`, and says so on stderr. Reading tenure from the full history is planned (ISSUE-016)
- **Prevention**: `tests/e2e.rs` scans a window around a returning author's commit. A signal about the whole history needs a test with a bounded scan

### 2026-12-21 - A Nested .vscode/tasks.json Was Not Sensitive
- **Issue**: `packages/app/.vscode/tasks.json` matched no sensitive pattern. Found in review
- **Root Cause**: The pattern `.vscode/tasks.json` has no wildcard, and patterns are tried against the whole path and the bare file name only
- **Solution**: Added `*/.vscode/tasks.json`
- **Prevention**: The pattern test now includes a nested path. A pattern with a directory in it needs a nested test case

### 2026-12-21 - The Kinds Rule Held Back an Unsigned Commit by an Unknown Committer
- **Issue**: A small unsigned commit in the name of an author who always signs, committed by an identity never seen, scores 3.0. The tool reported it before the kinds rule and held it back after. Found in review
- **Root Cause**: `author_committer_mismatch` and `unsigned_commit_anomaly` were one kind of evidence ("identity")
- **Solution**: `unsigned_commit_anomaly` is its own kind, "signing" (ADR-010)
- **Prevention**: `tests/e2e.rs` plants the shape. Before grouping two signals into one kind, plant a commit that has only those two and check whether the old tool reported it

### 2026-12-22 - The First Edit to a Sensitive Category Got No Outsider Bonus
- **Issue**: A new identity adding the first workflow a repository ever had scored 2.0 and was not reported, however old the repository. Found in review on 2026-12-21 and then seen on three real Megalodon commits (ISSUE-018)
- **Root Cause**: `rarity_bonus` returned 0 whenever the category had no earlier edits. The case was written for project setup and had no limit on the project's age
- **Solution**: The no-bonus case applies in the history's first 30 days only. After that a category's first edit gets the outsider bonus. A scan with `--since` cannot see the history start and keeps the old behaviour
- **Prevention**: `tests/e2e.rs` plants the commit in a 41-day-old project, a week-old project, and with a backdated author date. A rule that reads the history start needs a `--since` test that checks the weight. The date-window test only checked that the signal fired, so it would have passed a fix that gave the bonus to the first edit inside a window. The weight check was added first and failed until the scanner stopped reporting a history start under `--since`

## Tips

- Keep descriptions under 2-3 lines
- Focus on what was learned, not exhaustive details
- Include enough context for future reference
- Date entries so you know how recent the issue is
- Periodically clean out very old entries (6+ months)
