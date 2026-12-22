# Anomaly Signals

This document describes the anomaly signals implemented in the git-analyzer tool.
**Keep this document updated when adding or modifying signals.**

## Actor Aggregation

The tool aggregates signals per **actor** and provides ranked actor profiles in the `actors` section of the JSON report. This answers "who should I investigate?" in addition to "which commits are suspicious?"

### Author vs Committer Identity

Git commits have two distinct identities:

- **Author**: The person who originally wrote the code/changes. Set when the commit is first created.
- **Committer**: The person who last applied the commit to the repository. Updated by operations like rebase, cherry-pick, or `git am`.

**Actor aggregation uses the author email** as the actor key. This is intentional because:

1. The author is who actually wrote the potentially suspicious code
2. Committer often just reflects git workflow operations (rebasing, cherry-picking)
3. Security analysis focuses on "who wrote this" rather than "who pushed it"

Common scenarios where author ≠ committer:
- Cherry-picking commits from another branch
- Rebasing (committer becomes the rebaser)
- Applying patches via `git am`
- Maintainers committing contributors' pull requests

The `author_committer_mismatch` signal separately tracks when these identities differ, which can indicate impersonation or unusual workflow.

### Actor Profile Fields

Each actor profile includes:

| Field | Description |
|-------|-------------|
| `canonical_email` | Author email (after alias resolution) |
| `email_aliases` | Other emails that map to this canonical email |
| `total_score` | Sum of scores from all suspicious commits |
| `max_commit_score` | Highest single commit score |
| `total_commits` | Total commits by this actor in the scanned range |
| `suspicious_commit_count` | Number of commits above threshold |
| `first_seen` | Earliest commit timestamp (ISO 8601) |
| `last_seen` | Latest commit timestamp (ISO 8601) |
| `signal_counts` | Count of each signal type triggered |
| `top_commits` | Top N suspicious commits with SHA, score, timestamp, signals |

### CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--actor-top-commits` | 5 | Number of top suspicious commits per actor profile |
| `--actor-ranking` | `total_score` | Ranking metric: `total_score` or `max_commit_score` |

## Scan-Wide Flags That Change Signals

| Flag | Default | Description |
|------|---------|-------------|
| `--min-signal-kinds <N>` | 2 | Different kinds of evidence a commit needs before it is reported, on top of `--threshold`. `1` reports on the score alone. Lowered, with a warning, when the active signals cover fewer kinds |
| `--keep-copies` | off | With `--all-branches`, score every cherry-picked copy of a change separately. By default a change on several branches is scored once |
| `--no-merge-diff` | off | Do not compute what each merge commit itself introduced. Merges then show no files and `merge_size_outlier` cannot fire |
| `--enable-signal <NAME>` | - | Run only the named signals (repeatable) |
| `--disable-signal <NAME>` | - | Skip the named signals (repeatable) |
| `--list-signals` | - | Print the available signals and exit |

## Implemented Signals

### size_outlier

Detects commits where size metrics are statistical outliers for the actor.

- **Kind of evidence**: size
- **Metrics checked**: additions, deletions, files_changed
- **Trigger**: Any metric ≥ 2 z-scores above actor's mean
- **Weight**: `min(largest z-score, 3.0)`. One signal per commit, however many metrics are outliers (ADR-008)
- **Value**: Lists every outlier metric with its raw z-score, e.g. `additions=2597 z=5.40, files_changed=14 z=2.39`
- **Notes**:
  - Package manager lockfiles are excluded from size calculations (see ADR-005)
  - Merge commits are skipped; `merge_size_outlier` covers them, so a merge is not counted twice
  - Size alone tops out at 3.0, which equals the default `--threshold`, but size is one kind of evidence and a commit needs two to be reported (ADR-010)
- **Research**: Core factor in Anomalicious (ICSE 2021) - "outlier change properties"

### off_hours

Detects commits made during unusual hours for the actor based on their individual commit patterns.

Unlike fixed "office hours" detection, this signal adapts to each contributor's typical schedule. A developer who normally commits at 2am won't be flagged for late-night commits, but would be flagged for a 9am commit if that's unusual for them.

- **Kind of evidence**: timing
- **How it works**: Builds a per-actor histogram of commit times (by UTC hour) from baseline data, then calculates what percentage of the actor's commits occurred at each hour
- **Trigger**: Commit hour accounts for ≤5% of actor's historical commits
- **Requirements**: Actor must have ≥20 commits for signal to fire (ensures statistical significance)
- **Weight**: 1.0 standard, 1.5 if hour ratio ≤2% (very unusual time)
- **Example**: If a developer has 100 commits with 95 between 9am-6pm UTC, a 3am commit (1% ratio) triggers the signal with weight 1.5
- **Notes**:
  - Uses the UTC hour of author_time, converted from whatever offset the commit recorded
  - Why UTC: the offset comes from the machine that made the commit, so the local hour says nothing about when it happened. Someone committing as this actor from another timezone, at their own normal hours, lands on unusual UTC hours
  - Side effect: an actor who travels or crosses a daylight-saving change shifts by an hour or more
- **Research**: Behavioral baseline deviation; used in enterprise GitHub anomaly detection

### author_committer_mismatch

Detects commits where author and committer identities differ after alias normalization.

- **Kind of evidence**: identity
- **Trigger**: Author email ≠ committer email (after alias resolution), and committer is not in CI allowlist
- **Weight**:
  - Base: 1.0
  - +1.0 if author has ≤1 commits (potential impersonation target)
  - +0.5 if committer has 0 commits (unknown committer)
- **CLI flags**: `--ci-allowlist` to specify additional bot emails to filter
- **Notes**: The default CI allowlist is four exact emails (`src/allowlist.rs`): `noreply@github.com`, `github-actions[bot]@users.noreply.github.com`, `dependabot[bot]@users.noreply.github.com`, `renovate[bot]@renovatebot.com`. Matching is exact and case-insensitive, so ID-prefixed noreply addresses (`12345+name[bot]@users.noreply.github.com`) are not covered unless added with `--ci-allowlist`
- **Research**: Impersonation is a key attack vector; tj-actions attack used disguised commits

### first_time_large_change

Detects unusually large changes made within an actor's first N commits.

- **Kind of evidence**: size
- **Trigger**: Commit is within actor's first-commit window AND size > 2 z-scores above repo-wide first-commit baseline
- **Weight**: The z-score value
- **CLI flags**: `--first-commit-window` to configure N (default: 3)
- **Notes**: Package manager lockfiles excluded; compares against all actors' first commits, not just the individual
- **Research**: "Contributor trust" is a core Anomalicious factor

### sensitive_path

Detects commits that modify security-sensitive files or directories.

- **Kind of evidence**: target
- **Trigger**: Commit modifies files matching sensitive path patterns
- **Default patterns** (a pattern is tried against the whole path and against the file name; `*` also matches `/`):
  - CI/CD, `ci_cd` (base weight 1.0): `.github/workflows/*`, `.github/actions/*`, `action.yml`, `action.yaml`, `.gitlab-ci.yml`, `Jenkinsfile`, `.circleci/*`, `.travis.yml`
  - Dependencies, `dependency` (base weight 0.5): `package.json`, `Cargo.toml`, `requirements.txt`, `go.mod`, `*.lock`
  - Credentials, `credentials` (base weight 1.0): `*.pem`, `*.key`, `.env*`, `*secret*`, `*credential*`
  - Build scripts, `build_script` (base weight 1.0): `Makefile`, `Makefile.am`, `build.sh`, `Dockerfile`, `docker-compose.yml`, `configure.ac`, `*.m4`, `CMakeLists.txt`, `*.cmake`, `meson.build`, `build.gradle`, `build.gradle.kts`, `pom.xml`, `build.xml`, `setup.py`, `build.rs`, `*.config.js`, `*.config.cjs`, `*.config.mjs`, `*.config.ts`
  - Editor tasks, `editor_task` (base weight 1.0): `.vscode/tasks.json`, at the root or in any folder below it (`*/.vscode/tasks.json`)
- **Weight formula**:
  - `weight = base_weight + rarity_bonus`, computed for each category the commit touches; the highest wins
  - The rarity bonus asks whether the actor is one of the people who normally edit that category **in this repository**, counting only commits made before this one (in `git log` order):
    - +1.0 when the actor made under 5% of the repository's earlier edits in the category, and fewer than 10 of them
    - +0.5 when under 10%, and fewer than 20
    - 0.0 otherwise
    - When nobody edited the category before, there are no usual editors to compare with. The commit gets no bonus while the project is being set up, which is the first 30 days after the history's first commit, by author date. After that it gets +1.0, whoever makes it
    - A scan with `--since` cannot see where the history began, so there a category's first edit gets no bonus
  - Final range: 0.5 to 2.0
- **Value**: `paths=[...] category=<winning category> prior_edits=<actor's earlier edits> repo_prior_edits=<everyone's earlier edits> files=<matches>`
- **CLI flags**: `--sensitive-paths` for user-provided patterns file (format: `pattern:category` per line)
- **Notes**:
  - Categories are ci_cd, credentials, build_script, dependency, editor_task
  - Changed 2026-12-21 (ADR-012). The bonus used to depend on the actor's own rate of touching sensitive files. A new identity whose few commits all touch such files has a high rate, so it got no bonus: the event-stream attacker (7 of 16 commits on `package.json`) and a single-commit bot adding a workflow both scored the minimum
  - The count cap (10 and 20) matters in large repositories, where everyone's share is small: someone with 30 earlier edits knows the files however small their share
  - Changed 2026-12-22 (ISSUE-018). The first edit a category ever got used to have no bonus, however old the repository was. A new identity adding the first workflow to an established repository scored 2.0 with `new_author` and was not reported; where one earlier edit existed the same commit scored 3.0 and was. Three of the seven Megalodon commits in the known-bad test were that case and are now reported at 3.0
  - Cost of that change: honest first edits get the bonus too, such as a project's first `.travis.yml` or `Dockerfile` added in its second year. At most one commit per category can be a first edit, so at most five per history. Measured on the 21 test histories: 25 commits moved, 4 of them labelled, and two honest commits are newly reported
  - Limit: a project less than 30 days old has no bonus for a first edit, so a forged identity adding its first workflow scores 1.0 (the Megalodon commit in esp-wiz-toe)
  - Limit: the age of the project is read from author dates. A first edit whose author date is set back into the project's first month gets no bonus; it is then authored long before it was committed, which `author_committer_time_gap` reads (e2e test)
  - Limit: with `--since`, earlier edits are counted inside the window only, so an author whose edits are older than the window is weighed as an outsider (ISSUE-016, planned)
  - Build files added 2026-12-21 are edited often in C and JavaScript projects. On xz the wider list alone raised the number of commits reaching 3.0 from 165 to 199
- **Research**: Octopus Scanner malware targeted build files; GhostAction targeted workflow files; the xz backdoor's loader was an `.m4` file; PolinRider (2026) planted payloads in `*.config.js` files and `.vscode/tasks.json`; core Anomalicious factor

### file_ownership_anomaly

Detects when a contributor modifies files in directories they had never touched before that commit.

- **Kind of evidence**: location
- **Trigger**: >50% of files in a commit are in unfamiliar directories (at depth 2, e.g., `src/auth/`)
- **What "unfamiliar" means**: the scored commit is the actor's first commit in that directory. The baseline stores, per actor, each directory and the SHA of the actor's earliest commit touching it. A directory is unfamiliar only in that one commit
- **Requirements**: Actor must have ≥5 commits **before** this one. The count is of earlier commits, not the actor's final total, so a prolific actor's first commits do not fire
- **Weight**:
  - Base: 1.0
  - +0.5 if unfamiliar files include sensitive paths
  - +0.5 if unfamiliar ratio > 80%
  - Final range: 1.0 to 2.0
- **Notes**:
  - Root-level files are excluded from tracking; directories tracked at depth 2 (e.g., `src/auth`, `.github/workflows`)
  - Renamed files are tracked at their destination path (git's `{old => new}` notation is resolved)
  - "Earliest" follows `git log` order (newest first), the same ordering the first-commit window uses
  - There is no new-contributor bonus: it could not be reached once prior history is required. New contributors are covered by `first_time_large_change`
- **Research**: Core Anomalicious factor ("file history" / "proportion of ownership"); low-privilege contributor suddenly touching auth code is suspicious

### author_committer_time_gap

Detects large delta between author_time and committer_time.

- **Kind of evidence**: dates
- **Trigger**: Gap between timestamps exceeds 7 days (604,800 seconds)
- **Weight**:
  - Formula: `1.0 + 0.5 * log2(gap_days / 7)`
  - Capped at 3.0 for extreme gaps
  - 7-day gap = 1.0, 14-day = 1.5, 56-day = 2.5
- **Notes**: Uses absolute value of gap (direction doesn't matter); skips if either timestamp cannot be parsed; no minimum commits required since this is a per-commit anomaly
- **Research**: Timestamp anomalies used in forensic analysis of compromised repos; can indicate rebased malicious commits or timestamp manipulation

### binary_heavy

Detects commits with a high ratio of binary files.

- **Kind of evidence**: content
- **Trigger**: ≥50% of files in commit are binary (numstat "-" entries) AND commit has ≥2 files
- **Weight**:
  - Formula: `ratio * (1 + 0.5 * log2(binary_count))`
  - Capped at 3.0
  - Scales with both ratio and number of binary files
- **Notes**: Single-file commits are excluded to avoid false positives; binary files identified by `-` values in git numstat output
- **Research**: Binary files can hide malicious payloads and are harder to review; supply chain attacks often include compiled binaries or obfuscated artifacts

### merge_size_outlier

Detects merge commits with unusual size characteristics.

- **Kind of evidence**: size
- **Trigger**: Commit is a merge (>1 parent) AND any size metric (additions, deletions, files_changed) is ≥2 z-scores above actor's mean
- **What is measured**: merges are read with `git log --diff-merges=remerge`, so a merge shows only what the merge commit itself introduced (conflict resolutions, content added during the merge). The merged branch's own commits are scored separately and are not re-counted here
- **Weight**:
  - Formula: `max_zscore + 0.5` (merge bonus)
  - Capped at 3.0
  - Uses the highest z-score among all triggered metrics
- **CLI flags**: `--no-merge-diff` turns merge diffs off. Merges then show no files (git's default), and this signal cannot fire
- **Requirements**: git 2.36 or newer, and a repository git can write temporary objects into. Otherwise scan with `--no-merge-diff`
- **Not covered**: merges with three or more parents. Git prints a notice in place of their diff, so they show no files and this signal cannot fire for them. The notice is not counted in `stats.unparsed_numstat_lines`
- **Notes**: Includes parent count in signal output; a clean merge has no content of its own and is skipped; `size_outlier` does not fire on merges
- **Research**: Large merge commits are frequently rubber-stamped during code review; attackers may slip malicious changes into merge commits knowing they'll receive less attention

### message_anomaly

Detects commits with unusual message patterns.

- **Kind of evidence**: message
- **Anomalies detected**:
  - Empty or short messages (< 10 chars) - `type=short`
  - Generic messages ("fix", "update", "changes", "wip", "tmp", "test") on large commits (z > 2) - `type=generic_on_large`
  - "fixup!" or "squash!" prefixes - `type=fixup_squash`
  - Message length significantly shorter than actor's typical patterns (z > 2) - `type=length_outlier`
- **Weight**: Fixed 0.5 for all anomaly types (supporting signal)
- **Requirements**:
  - `type=length_outlier` requires actor to have ≥5 commits
  - `type=generic_on_large` requires commit size z > 2 (any of additions/deletions/files_changed)
- **Notes**: Message trimmed before length check; generic patterns matched case-insensitively on first word; message snippet truncated to 30 chars in output
- **Research**: Lower signal-to-noise ratio but useful as supporting signal; attackers may use generic messages to avoid scrutiny

### unsigned_commit_anomaly

Detects unsigned commits from identities whose commits are normally signed (SIG-017).

- **Kind of evidence**: signing
- **Trigger**: Commit has no signature AND at least one of:
  - the author's commits are ≥80% signed (author has ≥5 commits)
  - the committer's commits are ≥80% signed (committer has ≥5 commits)
- **Weight**:
  - Base: 1.0
  - +0.5 if the author condition holds
  - +0.5 if the committer condition holds
  - Capped at 2.0 (so 1.5 for one condition, 2.0 for both)
- **Why two rates**: a commit names two identities. The committer is the one who creates the signature, so the committer rate also covers hosting-service identities whose commits are always signed
- **Differences from the original SIG-017 note**:
  - No repo-wide trigger: it would flag every unsigned commit in a mostly-signed repo
  - No CI allowlist exemption: a bot that never signs has a low rate and stays quiet, while an unsigned commit claiming an always-signing committer is exactly what should fire
- **Notes**: Signature presence is read from the raw commit object and is **not verified**. Rates include the commit being scored. Silent for identities that never sign
- **Research**: An attacker with a stolen or spoofed identity can set the email fields but cannot produce the victim's signature

### commit_older_than_parent

Detects a commit whose committer date is earlier than its parent's (SIG-018).

- **Kind of evidence**: dates
- **Trigger**: The commit's committer time is more than 1 day before the committer time of its most recently committed parent
- **Weight**: 1.5; 2.5 when the commit predates its parent by 30 days or more
- **Value**: `days_before_parent=20.0`
- **Why**: a commit is made after the commit it builds on. A date before the parent's was set by hand or copied. History-rewriting attacks copy a real commit's dates onto a new commit and attach it to the current tip (Trivy tag hijack, ForceMemo)
- **Innocent causes**: `git rebase --committer-date-is-author-date`, `git am --committer-date-is-author-date`, a machine with a wrong clock
- **Base rate** (2026-12-21): 5 of 3,207 commits in xz, 27 of 152,157 in php-src, 0 in event-stream, minimap and thegreatsuspender. None predates its parent by 30 days
- **On real attacks** (2026-12-21, known-bad test): fires on all 75 commits of the Trivy tag hijack, at 2.5 on 72 of them and at 1.5 on the three whose copied dates fall within 30 days of the commit they sit on. It does not fire on the five ForceMemo commits: those keep the original author date and take a fresh committer date, so `author_committer_time_gap` and `author_committer_mismatch` catch them instead
- **How it is read**: the parent comes later in the `git log` stream, so its date is looked up through the `git cat-file --batch` process that already reads signatures. No dates are stored (ADR-001). A parent missing from a shallow clone is skipped
- **Notes**: runs on copies too (see "Copies of a commit")

### tag_only_commit

Detects a tag that points at a commit on no branch (SIG-019).

- **Kind of evidence**: refs
- **Trigger**: A tag points at the commit, and no local or remote-tracking branch contains it
- **Weight**: 1.5
- **Value**: `tags=[v1, v1.0.1]`
- **Why**: a release is normally tagged on a branch commit. A hijacked tag points at a commit made off to the side, so everyone installing the tag gets it while every branch looks untouched (actions-cool and the Trivy tag hijack, both in `docs/project_notes/research.md`)
- **Innocent causes**: projects that tag release commits which are never merged back
- **Requirements**: the scan reaches such commits only with `--all-branches`, or when the checked-out commit is itself such a tag. A repository with no branch at all (a CI checkout of one tag) is skipped: every tag would qualify
- **Base rate** (2026-12-21): 2 of 266 tags in minimap; 0 in event-stream, xz and thegreatsuspender. Not measured on php-src, whose test clone holds one branch
- **On real attacks** (2026-12-21, known-bad test): fires on all 75 Trivy commits and on the reviewdog commit, once the test has pointed the hijacked tags at them again. On those repositories as they are today it cannot fire: the Trivy tags were deleted and the reviewdog tag was moved back, so no ref reaches the commits
- **How it is read**: `git for-each-ref refs/tags` and `git rev-list --tags --not --branches --remotes`, once per scan (`src/refs.rs`). Only tagged commits are kept in memory
- **Limits**: a tag that was moved to another commit **on** a branch is not detected. Git keeps no record of where a tag used to point

### new_author

Adds weight to other evidence when the commit's author first appeared recently (SIG-020).

- **Kind of evidence**: tenure
- **Trigger**: All of:
  - another signal of kind size, content, target, location, timing, message or refs fired on the commit
  - the author's first commit in the scanned history is at most 30 days before this commit (author dates)
  - the author's first commit came more than 30 days after the history's first commit (founders are not new)
  - the scan is not limited with `--since`
- **Weight**: 1.0 within 7 days of the author's first commit, 0.5 within 30 days
- **Value**: `days_since_first_commit=4.6 earlier_commits=8`
- **Corroboration only**: being new is not suspicious, so the signal never fires alone. It does not corroborate identity, signing or date signals: a newcomer has no push access, so their patch is normally committed by someone else, later, and `author_committer_mismatch` already weighs a new author more. Without that exclusion 46 more xz commits would reach the threshold on two kinds: patches by 40 different authors, 45 of them committed by the project's maintainer, one of them authored under the attacker's identity
- **Notes**:
  - "Author" is the author email after alias resolution. An established person committing under a new address looks new; map the address with `--aliases` if it is known
  - A commit forged under an established identity has that identity's tenure and does not fire
  - It does not run with `--since`, and a warning says so. A windowed scan sees every author's first commit inside the window, so someone who was quiet until then would look new (ISSUE-016, planned)
  - Limit: tenure is measured between author dates, which the author sets. An identity can backdate its first commit by 31 days or more and no longer count as new. The backdated commit shows a dates signal, which alone is held back (ISSUE-017, planned)
- **Research**: the event-stream attacker's malicious commit came 5 days after their first. Anomalicious uses 7 days in its contributor-trust rules (T6)

## Kinds of evidence and the reporting rule

Every signal belongs to one kind of evidence (`--list-signals` shows them):

| Kind | Question it answers | Signals |
|------|---------------------|---------|
| size | How much changed, against the actor's habits? | `size_outlier`, `merge_size_outlier`, `first_time_large_change` |
| content | What type of content changed? | `binary_heavy` |
| target | What can the changed files do? | `sensitive_path` |
| location | Has the actor worked here before? | `file_ownership_anomaly` |
| identity | Who committed it? | `author_committer_mismatch` |
| signing | Is it signed, against the habits of the identities on it? | `unsigned_commit_anomaly` |
| dates | What do the commit's own dates say? | `author_committer_time_gap`, `commit_older_than_parent` |
| timing | When did the author work, against their habits? | `off_hours` |
| message | How does the commit describe itself? | `message_anomaly` |
| refs | How do branches and tags point at it? | `tag_only_commit` |
| tenure | How long has the author been here? | `new_author` |

A commit is **reported** when both hold (ADR-010):

1. its score, the sum of its signal weights, is at least `--threshold` (default 3.0)
2. its signals span at least `--min-signal-kinds` different kinds (default 2)

- **Why kinds and not signals**: signals of one kind fire together for one ordinary reason. A newcomer's one big commit is large on two size signals, and a commit dated before its parent was usually also committed long after it was written. Counting those twice is not more evidence
- **What it holds back**: in the four small test histories, 85 commits reach 3.0 on one kind. 66 are `size_outlier` alone, 17 are `author_committer_time_gap` alone, one is a large merge and one is binary-heavy
- **Why identity and dates are different kinds**: an applied patch shows both, a different committer and a later commit date, for one ordinary reason, and the first version of this rule put them in one kind. That held back a planted commit in the shape of a rewritten history: a commit that copies the author name, author date and subject line of a real commit by a one-time contributor, carries different file changes, and was committed 120 days later under a committer email the repository has never seen. The tool reported that commit before the rule existed, so the kinds were split. It is reported with and without `--all-branches`. The cost is that a patch applied weeks later by a maintainer is still reported: the split added 12 reported commits in xz, which have this pair and nothing else, and 847 in php-src. The evidence for the split is one planted commit, not a real attack
- **Why identity and signing are different kinds**: when someone else commits an author's work, the author's signature is gone for the same reason, and at first both signals were one kind. That held back a planted commit the tool reported before the rule existed: a small unsigned commit in the name of an author who always signs, committed by an identity the repository has never seen (score 3.0). Review found it, and `unsigned_commit_anomaly` became its own kind. The cost is one more reported commit in php-src and none in the other four histories. Few authors in those histories sign, so the cost in a project where everyone signs is not known
- **Why `sensitive_path` and `file_ownership_anomaly` are different kinds**: they often fire together, on someone's first edit to a CI or build directory. That pairing is rare and is the compromised-account case the tool exists for, so it is reported. Treating them as one kind would hold back 206 more commits on php-src (5,628 reported against 5,834) and one on xz
- **`--threshold 0`** lists every commit and ignores the kinds rule
- **`--min-signal-kinds 1`** restores reporting on the score alone
- **Fewer active signals**: with `--enable-signal` or `--disable-signal` the active signals may cover fewer kinds than `--min-signal-kinds`. The requirement is then lowered to what they can reach, with a warning, so that a scan limited to one signal does not come back empty. `scan.min_signal_kinds` in the report is the value applied
- **In the report**: each commit has `signal_kinds`; `stats.held_back_count` counts commits that reached the threshold on too few kinds
- **Measured effect** (2026-12-21, default settings, before → after all of that day's changes): xz 172 → 158 reported, minimap 101 → 85, thegreatsuspender 72 → 63, php-src 6,033 → 5,834, event-stream 10 → 14. No labelled malicious commit that was reported before is lost, and the three planted attack-shaped commits are reported
- **The threshold was left at 3.0 on purpose.** At 2.5 with two kinds the event-stream payload (2.5) is reported, but the report grows past its old size (xz 226 against 172 before these changes, php-src 8,083 against 6,033), and that commit and the first forged php-src commit both sit exactly on 2.5. Nine labelled commits are too few to move a default onto them. Use `--threshold 2.5` when a wider net is worth it

## Copies of a commit

With `--all-branches` the same change often appears several times: where it was written, and on each release branch it was cherry-picked to. By default such copies are recognised and the change is scored once (ADR-011).

- **What counts as a copy**: two things must hold. Merges and commits without file changes are never copies
  - The same author name and email, author date, subject line, and files with the same added and deleted line counts as an older commit. This is read from `git log` on the baseline pass and only makes the commits candidates
  - The same content. Between the passes the candidates are compared by `git patch-id` over each one's diff with no context lines (`git diff-tree -U0`). The added and removed lines must be equal; the lines around them may differ, as they do on another branch. For a binary file the old and new content must be equal
- **Which one is the original**: the oldest in `git log` order. This may be a commit on a release branch and not the one on the main branch, when both were made at about the same time
- **What happens to a copy**:
  - It does not count again in its author's baselines
  - It is scored only by signals that read something a copy has of its own and a cherry-pick does not explain: `unsigned_commit_anomaly` (on the committer's signing habit only; whoever made the copy did the signing), `commit_older_than_parent`, `tag_only_commit`
  - `author_committer_mismatch` and `author_committer_time_gap` do not run on it. A different committer and a later commit date are what a cherry-pick is
  - In the report it carries `copy_of` (the original's hash). The original carries `copies` (the copies' hashes)
- **Why content is compared**: whoever forges a commit chooses its author, dates, subject, files and line counts. Recognising copies by those alone let a forged commit pass as a cherry-pick and lose every signal but three; that was found in review and fixed before the feature was merged (see `bugs.md`, 2026-12-21)
- **A candidate with other content** is scored in full, as a commit of its own. A backport that was reworded to fit an older branch is in this group
- **Limit**: a commit with the metadata **and** the exact content of an older commit is a copy whoever made it, so its different committer and later commit date are not scored. Its content is the original's, which is scored
- **Cost**: one `git diff-tree` and one `git patch-id` process between the passes, over the candidates only
- **CLI flags**: `--keep-copies` scores every copy as a separate commit, as before 2026-12-21
- **Effect** (xz, every branch, 4,817 commits): 2,531 commits share a key with another, and comparing them takes about 0.6 seconds. 1,358 are copies. 25 change other lines than the older commit they resemble: backports on release branches, adapted to the older code. 21 of those are scored in full, the other 4 are copies of one of the 21, and 10 are reported, each on its later commit date plus one other kind of evidence. 205 commits are reported in all; with `--keep-copies` the same build reports 597

## Signature data

Every reported commit carries a `signature` object, whether or not any signal fired.

- **Fields**: `kind` is `none`, `ssh`, `pgp`, `x509` or `other`. `key` is the key the signature claims, or null
  - SSH: the embedded public key as `<type> <base64>`, the form used in `authorized_keys`
  - PGP: the 16-hex-digit issuer key ID
  - X.509 and unrecognised signatures: null
- **Unverified**: presence, type and claimed key only. A forged commit can embed any key. Use the data to group and compare commits, then verify the ones that matter with git
- **How it is read**: one `git cat-file --batch` process runs beside `git log` and the `gpgsig` header is parsed (`src/signature.rs`). `%G?` is not used: without an allowed-signers file it reports SSH-signed commits as unsigned, and it runs gpg for every PGP-signed commit
- **Also reported**: `committer_ts` on each commit and `stats.signed_commits` for the scan

## Planned Signals

### Medium Priority

#### deletion_ratio_spike

Detects high deletions-to-additions ratio for the actor.

- **Rationale**: Unusual deletion patterns may indicate data exfiltration prep or sabotage
- **Trigger**: Ratio threshold or z-score against per-actor history
- **Data**: Additions/deletions already available

#### extension_anomaly

Detects unusual file extensions for the actor.

- **Rationale**: Actor who normally edits `.js` files suddenly editing `.sh` or `.yml` is notable
- **Trigger**: Compare extension distribution to actor baseline
- **Data**: File paths already collected

#### directory_scatter

Detects unusually high number of top-level directories changed.

- **Rationale**: Commits touching many unrelated areas may indicate broad unauthorized changes
- **Trigger**: Z-score against per-actor baseline
- **Data**: File paths already collected

### Low Priority

#### rename_copy_spike

Detects mass renames/copies in a single commit.

- **Rationale**: Can be used to obscure malicious changes
- **Trigger**: Threshold on rename/copy count
- **Data**: Requires `git log --name-status` and parsing R/C entries

## Explicitly Excluded (Expensive)

These signals require expensive operations or external data:

- **entropy_heavy_changes** - Needs per-path baselines or content inspection
- **pr_context** - Would need GitHub/GitLab API integration (out of scope for git-only tool)

## Implementation Details

### Constants (src/signals/, one file per detector)

- `MIN_SIZE_ZSCORE`: 2.0 - Minimum z-score to trigger size-based signals
- `MIN_FIRST_COMMIT_ZSCORE`: 2.0 - Minimum z-score for first-time large change
- `OFF_HOURS_RATIO`: 0.05 - Maximum ratio to consider "off hours"
- `MIN_COMMITS_FOR_HOUR_SIGNAL`: 20 - Minimum commits before off_hours can fire
- `OWNERSHIP_DIR_DEPTH`: 2 - Directory depth for file ownership tracking
- `UNFAMILIAR_THRESHOLD`: 0.5 - Minimum unfamiliar ratio to trigger file_ownership_anomaly
- `MIN_COMMITS_FOR_OWNERSHIP`: 5 - Commits the actor must have made before the scored commit for file_ownership_anomaly to fire
- `TIME_GAP_THRESHOLD_SECS`: 604,800 - Minimum gap (7 days) to trigger author_committer_time_gap
- `BINARY_HEAVY_THRESHOLD`: 0.5 - Minimum binary file ratio (50%) to trigger binary_heavy
- `MIN_FILES_FOR_BINARY_SIGNAL`: 2 - Minimum files in commit before binary_heavy can fire
- `MERGE_SIZE_WEIGHT_BONUS`: 0.5 - Bonus weight added to merge commits with size outliers
- `MIN_MESSAGE_LENGTH`: 10 - Minimum message length (chars) before triggering short message signal
- `GENERIC_LARGE_COMMIT_ZSCORE`: 2.0 - Z-score threshold for considering a commit "large" (generic message check)
- `MIN_MESSAGE_LENGTH_ZSCORE`: 2.0 - Z-score threshold for message length deviation
- `MIN_COMMITS_FOR_LENGTH_SIGNAL`: 5 - Minimum commits before length_outlier can fire
- `SIGNED_RATE_THRESHOLD`: 0.8 - Share of signed commits at or above which an identity "normally signs"
- `MIN_COMMITS_FOR_SIGNING_SIGNAL`: 5 - Commits an identity needs before its signing rate is used
- `OUTSIDER_SHARE`: 0.05, `OUTSIDER_MAX_EDITS`: 10 - Share of a category's earlier edits, and count, below which sensitive_path adds its full rarity bonus
- `OCCASIONAL_SHARE`: 0.10, `OCCASIONAL_MAX_EDITS`: 20 - The same pair for half the bonus
- `SETUP_DAYS`: 30 (set to `NEW_AUTHOR_DAYS`) - How long after the history's first commit a category's first edit gets no bonus from sensitive_path
- `OLDER_THAN_PARENT_TOLERANCE_SECS`: 86,400 - How far before its parent a commit may be dated before commit_older_than_parent fires
- `LONG_BACKDATE_DAYS`: 30 - From this many days before the parent, commit_older_than_parent weighs 2.5
- `NEW_AUTHOR_DAYS`: 30 - How long after their first commit an author counts as new
- `VERY_NEW_AUTHOR_DAYS`: 7 - Within this many days new_author carries its full weight
- `DEFAULT_PATTERNS` (`src/sensitive_paths.rs`) - The default sensitive patterns, by category

### Package Manager Lockfiles (Ignored for Size Signals)

Changes to these files are excluded from size-based signal calculations:
- package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml
- Cargo.lock, Pipfile.lock, poetry.lock, Gemfile.lock
- composer.lock, go.sum, packages.lock.json, packages-lock.json

## Research Sources

This signal design is informed by academic research and real-world attack analysis:

### Academic Papers

- **Anomalicious (ICSE 2021)** - Microsoft Research
  - URL: https://www.microsoft.com/en-us/research/publication/anomalicious-automated-detection-of-anomalous-and-potentially-malicious-commits-on-github/
  - Authors: D. Gonzalez, T. Zimmermann, P. Godefroid, M. Schäfer
  - Key contribution: 5-factor detection model (outlier properties, sensitive files, file history, PRs, contributor trust)
  - Results: found 8 of 15 known-malicious commits (53.33%) with thresholds tuned on those 15 repositories. Its "under 1% of commits flagged" figure is from a separate run on 100 npm repositories with stricter thresholds, so the two numbers do not describe one configuration
  - This tool shares the paper's premise, not its rules: see `docs/project_notes/research.md`, "The Tool Shares the Paper's Premise, Not Its Rules"

- **SoK: Taxonomy of Attacks on Open-Source Software Supply Chains** (IEEE S&P)
  - URL: https://oaklandsok.github.io/papers/ladisa2023.pdf
  - Key contribution: Comprehensive taxonomy of supply chain attack vectors

- **NSF Research on GitHub Contribution Attribution**
  - URL: https://par.nsf.gov/biblio/10608680
  - Key finding: 85.9% of projects vulnerable to contribution workflow abuse
  - Key finding: 95.4% of users never sign commits

### Real-World Attack Analysis

- **tj-actions/changed-files Supply Chain Attack (March 2025)** - Palo Alto Unit 42
  - URL: https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/
  - Attack pattern: Modified GitHub Action code, retroactively updated version tags
  - Detection signals: Commit disguised as renovate[bot], modified CI workflow files

- **GhostAction Campaign** - GitGuardian
  - URL: https://blog.gitguardian.com/ghostaction-campaign-3-325-secrets-stolen/
  - Impact: 3,325 secrets stolen across 817 repositories
  - Attack pattern: Injected malicious workflows, targeted CI/CD pipelines

- **Octopus Scanner Malware**
  - Attack pattern: Targeted NetBeans projects by modifying build files
  - Detection signals: Modifications to build infrastructure files

### Detection Tool References

- **Enterprise GitHub Security Anomaly Detection** (Shell IT, 2023)
  - Analyzed 227M audit entries across 6000 users
  - Used unsupervised learning for behavioral baseline deviation
