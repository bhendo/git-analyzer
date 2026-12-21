# Signals: how to read them

Each signal on a commit has a `weight` and a `value`. The weight feeds the score. The value holds the numbers that made it fire. This file says what each one means, what usually causes it innocently, and what to check next.

Exact thresholds and weight formulas live in `docs/anomaly_signals.md` at the repository root.

Two things apply to all of them:

- "The actor" is the **author email**. The tool compares a commit with other commits under the same author email, including the commit itself.
- Signals that need history stay silent for authors with few commits. Silence is not a clean result.

## Contents

- [size_outlier](#size_outlier)
- [merge_size_outlier](#merge_size_outlier)
- [first_time_large_change](#first_time_large_change)
- [off_hours](#off_hours)
- [sensitive_path](#sensitive_path)
- [file_ownership_anomaly](#file_ownership_anomaly)
- [author_committer_mismatch](#author_committer_mismatch)
- [author_committer_time_gap](#author_committer_time_gap)
- [unsigned_commit_anomaly](#unsigned_commit_anomaly)
- [binary_heavy](#binary_heavy)
- [message_anomaly](#message_anomaly)

## size_outlier

- **Means:** the commit is much larger than this author's usual commit, in lines added, lines deleted or files changed.
- **Value:** `additions=3000 z=3.13, files_changed=6 z=2.90`. `z` is how many standard deviations above the author's average. One signal per commit, weight up to 3.0.
- **Innocent causes:** generated code, vendored dependencies, formatting runs, bulk renames with edits, an initial import. Lockfiles are already excluded.
- **Check next:** `git show --no-mailmap --stat SHA`. Is the bulk in one generated or vendored area? A large commit is a good place to hide a small change, so skim the files that do not fit the commit message.
- **Note:** not raised on merge commits (see `merge_size_outlier`). An author needs roughly six or more commits before this can fire at all.

## merge_size_outlier

- **Means:** a merge commit introduced a lot of content of its own. The tool looks only at what the merge commit adds beyond a clean automatic merge: hand-resolved conflicts and anything slipped in during the merge. The merged branch's own commits are scored separately.
- **Value:** `parents=2 z=6.00 additions=5000`.
- **Innocent causes:** a large, legitimate conflict resolution.
- **Check next:** `git show --no-mailmap --remerge-diff SHA` shows exactly what the merge itself changed. Content in a merge that is on neither parent deserves a careful read, because merges are rarely reviewed line by line.
- **Note:** cannot fire when the scan used `--no-merge-diff` (`scan.merge_diff` is `false`). Git cannot show what a merge of three or more parents changed by itself, so those merges always look empty. The preflight counts them; read each with `git show --no-mailmap -m --stat SHA`.

## first_time_large_change

- **Means:** one of an author's first three commits is large compared with other authors' first commits.
- **Value:** `total_changes=9200 z=2.40`.
- **Innocent causes:** a new team member landing a feature, an import under a new email address.
- **Check next:** is this really a new person, or a new address for someone already present? Run the identity pivot on the name.

## off_hours

- **Means:** the commit was made at an hour of the day, in UTC, when this author rarely commits (at most 5% of their commits). Needs 20 commits of history.
- **Value:** `utc_hour=3 ratio=0.043`: 4.3% of the author's commits fall in that UTC hour.
- **Innocent causes:** travel, a deadline, a daylight-saving shift, a one-off late night.
- **Check next:** the UTC offset in `ts`. An unusual hour together with an unusual offset suggests a different machine or place. Several commits clustered in the same odd hours are more telling than one.
- **Note:** the timestamp is written by the committing machine and can be set to anything.

## sensitive_path

- **Means:** the commit touches files that control builds, releases or secrets: CI workflows, dependency manifests, build scripts, files that look like credentials.
- **Value:** `paths=[.github/workflows/release.yml(.github/workflows/*)] touch_rate=0.021 files=1`. Each path is followed by the pattern it matched. `touch_rate` is the share of this author's commits that touch such files; a low rate adds weight.
- **Innocent causes:** routine dependency bumps and CI maintenance, which are common. For someone whose job is the pipeline, this signal alone means little.
- **Check next:** read the diff. In CI files look for new download-and-run steps, new secrets being printed or sent somewhere, changed triggers (`pull_request_target`, `workflow_dispatch`), and actions pinned to a new source. In manifests look for new or renamed dependencies and changed registries or install scripts.
- **Note:** the patterns match by name, so `*secret*` also matches harmless files with that word in the path.

## file_ownership_anomaly

- **Means:** most of the files in the commit are in directories this author had never committed to before this commit. Needs five earlier commits by the author.
- **Value:** `unfamiliar_ratio=1.00 dirs=[.github/workflows, infra/deploy] sensitive=1`. `sensitive` counts unfamiliar files that also match a sensitive path. Directories are compared two levels deep (`src/api`), so a new folder further down an area the author already works in does not count.
- **Innocent causes:** starting work on a new area, creating a new module (a brand-new directory is unfamiliar to everyone), a reorganisation.
- **Check next:** did the directory exist before, and who normally works there? `git log --no-mailmap --format='%an <%ae>' -- DIR | sort | uniq -c | sort -rn`. An established author's first-ever change in someone else's area, especially a sensitive one, is worth a read.

## author_committer_mismatch

- **Means:** author and committer are different identities, and the committer is not a known bot.
- **Value:** `author=a@x committer=b@y author_commits=1 committer_commits=0`. The counts are how many commits each identity has authored in the scan. A committer count of 0 means that identity never appears as an author.
- **Innocent causes:** very common. Maintainers applying patches, rebases, cherry-picks, squash merges through a hosting service.
- **Check next:** is this pairing normal for the repository? Count the pairs with the census command. A pairing seen once is more interesting than one seen hundreds of times.

## author_committer_time_gap

- **Means:** the author time and committer time are more than seven days apart.
- **Value:** `gap_days=42.0`.
- **Innocent causes:** rebasing old work, cherry-picking, long-lived pull requests.
- **Check next:** on its own, little. Together with a mismatch or an unsigned commit it suggests the commit was rewritten after it was first made; ask by whom.

## unsigned_commit_anomaly

- **Means:** the commit is unsigned although this identity's commits are normally signed. It checks both the author (are commits under this email usually signed?) and the committer (does whoever commits under this email usually sign?).
- **Value:** `author_signed=44/47 committer=dana@corp.example committer_signed=44/48`: signed out of total, for each.
- **Innocent causes:** a machine without the signing key set up; a rebase, cherry-pick or amend by someone else or by tooling, all of which drop the original signature.
- **Check next:** compare with the identity's other commits in the pivot: same UTC offset, same hours, same kind of change? An unsigned commit that also differs in offset and touches unusual files is a strong lead. An unsigned commit claiming a hosting service's web committer is suspect, because the service signs its own commits.
- **Note:** presence only. A signed commit is not shown to be genuine until you verify it, and the key it names may not belong to the person.

## binary_heavy

- **Means:** at least half of the files in the commit are binary, and there are at least two files.
- **Value:** `binary=8 total=10 ratio=0.80`.
- **Innocent causes:** images, fonts, test fixtures, design assets.
- **Check next:** file types and locations. Executables, archives, or binaries placed in build, vendor or script directories deserve a look. Binary content cannot be reviewed in a diff, which is what makes it a hiding place.

## message_anomaly

- **Means:** something about the commit message is unusual. Weight 0.5 each; a supporting signal.
- **Value:** starts with `type=`:
  - `short`: fewer than 10 characters.
  - `fixup_squash`: begins with `fixup!` or `squash!`.
  - `generic_on_large`: a message whose first word is generic (fix, update, changes, wip, tmp, test) on a commit that is large for the author.
  - `length_outlier`: much shorter than this author's usual message.
- **Innocent causes:** haste. Very common.
- **Check next:** nothing by itself. It adds a little weight when the same commit has other signals.
