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

## Tips

- Keep descriptions under 2-3 lines
- Focus on what was learned, not exhaustive details
- Include enough context for future reference
- Date entries so you know how recent the issue is
- Periodically clean out very old entries (6+ months)
