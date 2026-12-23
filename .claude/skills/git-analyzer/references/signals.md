# Signals: how to read them

Each signal on a commit has a `weight` and a `value`. The weight feeds the score. The value holds the numbers that made it fire. This file says what each one means, what usually causes it innocently, and what to check next.

Exact thresholds and weight formulas live in `docs/anomaly_signals.md` at the repository root.

Each signal is one kind of evidence, shown in brackets after its name below. A commit is in the ranked report only if its signals are of at least two kinds; the full dump lists every commit.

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
- [commit_older_than_parent](#commit_older_than_parent)
- [tag_only_commit](#tag_only_commit)
- [new_author](#new_author)
- [binary_heavy](#binary_heavy)
- [message_anomaly](#message_anomaly)

## size_outlier

- **Kind:** size.
- **Means:** the commit is much larger than this author's usual commit, in lines added, lines deleted or files changed.
- **Value:** `additions=3000 z=3.13, files_changed=6 z=2.90`. `z` is how many standard deviations above the author's average. One signal per commit, weight up to 3.0.
- **Innocent causes:** generated code, vendored dependencies, formatting runs, bulk renames with edits, an initial import. Lockfiles are already excluded.
- **Check next:** `git show --no-mailmap --stat SHA`. Is the bulk in one generated or vendored area? A large commit is a good place to hide a small change, so skim the files that do not fit the commit message.
- **Note:** not raised on merge commits (see `merge_size_outlier`). An author needs roughly six or more commits before this can fire at all.

## merge_size_outlier

- **Kind:** size.
- **Means:** a merge commit introduced a lot of content of its own. The tool looks only at what the merge commit adds beyond a clean automatic merge: hand-resolved conflicts and anything slipped in during the merge. The merged branch's own commits are scored separately.
- **Value:** `parents=2 z=6.00 additions=5000`.
- **Innocent causes:** a large, legitimate conflict resolution.
- **Check next:** `git show --no-mailmap --remerge-diff SHA` shows exactly what the merge itself changed. Content in a merge that is on neither parent deserves a careful read, because merges are rarely reviewed line by line.
- **Note:** cannot fire when the scan used `--no-merge-diff` (`scan.merge_diff` is `false`). Git cannot show what a merge of three or more parents changed by itself, so those merges always look empty. The preflight counts them; read each with `git show --no-mailmap -m --stat SHA`.

## first_time_large_change

- **Kind:** size.
- **Means:** one of an author's first three commits is large compared with other authors' first commits.
- **Value:** `total_changes=9200 z=2.40`.
- **Innocent causes:** a new team member landing a feature, an import under a new email address.
- **Check next:** is this really a new person, or a new address for someone already present? Run the identity pivot on the name.

## off_hours

- **Kind:** timing.
- **Means:** the commit was made at an hour of the day, in UTC, when this author rarely commits (at most 5% of their commits). Needs 20 commits of history.
- **Value:** `utc_hour=3 ratio=0.043`: 4.3% of the author's commits fall in that UTC hour.
- **Innocent causes:** travel, a deadline, a daylight-saving shift, a one-off late night.
- **Check next:** the UTC offset in `ts`. An unusual hour together with an unusual offset suggests a different machine or place. Several commits clustered in the same odd hours are more telling than one.
- **Note:** the timestamp is written by the committing machine and can be set to anything.

## sensitive_path

- **Kind:** target.
- **Means:** the commit touches files that control builds, releases or secrets: CI workflows and action definitions, dependency manifests, build scripts and build-tool configuration, editor task files, files that look like credentials.
- **Value:** `paths=[.github/workflows/release.yml(.github/workflows/*)] category=ci_cd prior_edits=0 repo_prior_edits=37 files=1`. Each path is followed by the pattern it matched. `prior_edits` is how many earlier commits by this author touched that category of file; `repo_prior_edits` is how many earlier commits by anyone did. The weight depends on the kind of file and on the author's share of the earlier edits. For CI, build, credential and editor task files it is 2.0 for an outsider (few or none of the earlier edits), 1.5 for an occasional editor and 1.0 for a usual one. For dependency files it is 1.5, 1.0 and 0.5. So read the weight together with `category`: 1.0 is a usual editor of CI files but only an occasional editor of dependency files. `repo_prior_edits=0` marks the first edit that category of file ever got in this history. It carries the outsider weight whoever made it, unless the commit is dated within 30 days of the history's first commit, when a project is still being set up. With `--since`, both counts cover the window only, and a category's first edit inside the window gets no outsider weight, because the scan cannot see what came before.
- **Innocent causes:** routine dependency bumps and CI maintenance, which are common. A newcomer's first dependency bump gets the outsider weight too. So does the first CI file, Dockerfile or `.env` example an established project ever gets, once per category, even from its maintainer. For someone whose job is the pipeline, this signal alone means little.
- **Check next:** read the diff. In CI files look for new download-and-run steps, new secrets being printed or sent somewhere, changed triggers (`pull_request_target`, `workflow_dispatch`), and actions pinned to a new source. In manifests look for new or renamed dependencies and changed registries or install scripts.
- **Note:** the patterns match by name, so `*secret*` also matches harmless files with that word in the path.

## file_ownership_anomaly

- **Kind:** location.
- **Means:** most of the files in the commit are in directories this author had never committed to before this commit. Needs five earlier commits by the author.
- **Value:** `unfamiliar_ratio=1.00 dirs=[.github/workflows, infra/deploy] sensitive=1`. `sensitive` counts unfamiliar files that also match a sensitive path. Directories are compared two levels deep (`src/api`), so a new folder further down an area the author already works in does not count.
- **Innocent causes:** starting work on a new area, creating a new module (a brand-new directory is unfamiliar to everyone), a reorganisation.
- **Check next:** did the directory exist before, and who normally works there? `git log --no-mailmap --format='%an <%ae>' -- DIR | sort | uniq -c | sort -rn`. An established author's first-ever change in someone else's area, especially a sensitive one, is worth a read.

## author_committer_mismatch

- **Kind:** identity.
- **Means:** author and committer are different identities, and the committer is not a known bot.
- **Value:** `author=a@x committer=b@y author_commits=1 committer_commits=0`. The counts are how many commits each identity has authored in the scan. A committer count of 0 means that identity never appears as an author.
- **Innocent causes:** very common. Maintainers applying patches, rebases, cherry-picks, squash merges through a hosting service.
- **Check next:** is this pairing normal for the repository? Count the pairs with the census command. A pairing seen once is more interesting than one seen hundreds of times.

## author_committer_time_gap

- **Kind:** dates.
- **Means:** the author time and committer time are more than seven days apart.
- **Value:** `gap_days=42.0`.
- **Innocent causes:** rebasing old work, cherry-picking, long-lived pull requests.
- **Check next:** alone, little, and a commit with only this signal is not in the ranked report. Together with a mismatch or an unsigned commit it suggests the commit was rewritten after it was first made; ask by whom.

## unsigned_commit_anomaly

- **Kind:** signing.
- **Means:** the commit is unsigned although this identity's commits are normally signed. It checks both the author (are commits under this email usually signed?) and the committer (does whoever commits under this email usually sign?).
- **Value:** `author_signed=44/47 committer=dana@corp.example committer_signed=44/48`: signed out of total, for each.
- **Innocent causes:** a machine without the signing key set up; a rebase, cherry-pick or amend by someone else or by tooling, all of which drop the original signature.
- **Check next:** compare with the identity's other commits in the pivot: same UTC offset, same hours, same kind of change? An unsigned commit that also differs in offset and touches unusual files is a strong lead. An unsigned commit claiming a hosting service's web committer is suspect, because the service signs its own commits.
- **Note:** presence only. A signed commit is not shown to be genuine until you verify it, and the key it names may not belong to the person.

## commit_older_than_parent

- **Kind:** dates.
- **Means:** the commit's committer date is more than a day earlier than the commit it sits on. A commit is made after its parent, so the date was set by hand or copied from elsewhere.
- **Value:** `days_before_parent=20.0`. Weight 1.5, or 2.5 from 30 days.
- **Innocent causes:** a rebase or `git am` run with `--committer-date-is-author-date`, a machine with a wrong clock. It is rare: a handful of commits per several thousand in the histories it was tested on.
- **Check next:** `git log --no-mailmap --format='%H %cI %aI %cn' -3 SHA` to see the dates around it. History-rewriting attacks copy a real commit's dates onto a new commit and attach it to the current tip, so look for an older commit with the same author date and subject (`git log --no-mailmap --all --format='%H %aI %s' | grep 'SUBJECT'`), and compare the two diffs.

## tag_only_commit

- **Kind:** refs.
- **Means:** a tag points at this commit and no branch contains it. Releases are normally tagged on a branch commit.
- **Value:** `tags=[v1, v1.0.1]`.
- **Innocent causes:** some projects tag release commits that are never merged back. If every release tag in the repository fires, it is the project's habit.
- **Check next:** what the commit changes compared with the branch it forked from (`git show --no-mailmap --stat SHA`), who committed it, and whether it is signed like the project's other release commits. A tag that people install by name, sitting on a side commit with a workflow or install-script change, is how a hijacked tag looks.
- **Note:** found only with `--all-branches`, because a HEAD scan never reaches such a commit. A tag that was moved to a different commit on a branch is not detected; git does not record where a tag used to point.

## new_author

- **Kind:** tenure.
- **Means:** the author's first commit in this history was at most 30 days before this commit, and the commit has another signal about what it changed.
- **Value:** `days_since_first_commit=4.6 earlier_commits=8`. Weight 1.0 within 7 days, 0.5 within 30.
- **Innocent causes:** every new contributor. It never fires by itself for that reason, and it does not fire on top of `author_committer_mismatch` alone, since a newcomer's patch is normally committed by someone else.
- **Check next:** is this really a new person, or a new email for an existing one, or a lookalike of an existing one? Run the identity pivot on the name. Then read what the other signal points at.
- **Note:** a commit forged under an established identity has that identity's history and does not get this signal. It does not run in a scan with `--since`. It trusts author dates, so an identity whose first commit is backdated by a month or more does not get it either; check the commit dates of a suspect identity's earliest commits.

## binary_heavy

- **Kind:** content.
- **Means:** at least half of the files in the commit are binary, and there are at least two files.
- **Value:** `binary=8 total=10 ratio=0.80`.
- **Innocent causes:** images, fonts, test fixtures, design assets.
- **Check next:** file types and locations. Executables, archives, or binaries placed in build, vendor or script directories deserve a look. Binary content cannot be reviewed in a diff, which is what makes it a hiding place.

## message_anomaly

- **Kind:** message.
- **Means:** something about the commit message is unusual. Weight 0.5 each; a supporting signal.
- **Value:** starts with `type=`:
  - `short`: fewer than 10 characters.
  - `fixup_squash`: begins with `fixup!` or `squash!`.
  - `generic_on_large`: a message whose first word is generic (fix, update, changes, wip, tmp, test) on a commit that is large for the author.
  - `length_outlier`: much shorter than this author's usual message.
- **Innocent causes:** haste. Very common.
- **Check next:** nothing by itself. It adds a little weight when the same commit has other signals.
