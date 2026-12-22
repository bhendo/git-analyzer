# git-analyzer

A supply chain security tool that scans Git repository history to detect anomalous and potentially malicious commits.

## Overview

git-analyzer identifies suspicious activity patterns in Git repositories that could indicate compromised accounts, unauthorized changes, or supply chain attacks. It analyzes commit metadata against per-actor behavioral baselines to surface commits that deviate from normal patterns.

The detection signals are based on academic research ([Anomalicious, ICSE 2021](https://arxiv.org/pdf/2103.03846)) and real-world supply chain attack analysis (tj-actions, GhostAction, Octopus Scanner).

The output is a ranked list of leads for an analyst, not a verdict. See [Limits](#limits).

## Features

The tool detects 14 anomaly signals:

| Signal | Description |
|--------|-------------|
| **size_outlier** | Commit is a statistical outlier for its author in additions, deletions, or files changed (one signal per commit) |
| **off_hours** | Commit made at a UTC hour that is unusual for that specific actor |
| **author_committer_mismatch** | Author and committer identities differ |
| **first_time_large_change** | Unusually large changes from new contributors |
| **sensitive_path** | Commits touching CI/CD configs, credentials, build scripts, dependency files, or editor task files, weighted up when the author is not one of the repository's usual editors of them |
| **file_ownership_anomaly** | Commit is the actor's first in a directory, after at least 5 earlier commits elsewhere |
| **author_committer_time_gap** | Large time gap between author and committer timestamps |
| **binary_heavy** | Commits with high percentage of binary files |
| **merge_size_outlier** | Merge commit that itself introduces an unusual amount of content |
| **message_anomaly** | Commits with unusual message patterns (short, generic, fixup) |
| **unsigned_commit_anomaly** | Unsigned commit from an identity whose commits are normally signed |
| **commit_older_than_parent** | Commit dated more than a day before the commit it builds on |
| **tag_only_commit** | A tag points at a commit that no branch contains |
| **new_author** | Adds weight to other signals when the author first appeared within 30 days; never fires alone |

A commit is reported when its score reaches the threshold **and** its signals are of at least two different kinds, so a commit is not reported for being only large. See [Kinds of evidence](docs/anomaly_signals.md#kinds-of-evidence-and-the-reporting-rule).

Every reported commit also carries its signature type and claimed signing key, both timestamps, and all four identity fields. Details for each signal are in [docs/anomaly_signals.md](docs/anomaly_signals.md).

## Installation

Requires Rust 1.88+ (edition 2024) and `git` on PATH. Git 2.36+ is needed for merge diffs; with older git, pass `--no-merge-diff`.

```bash
# Clone the repository
git clone https://github.com/bhendo/git-analyzer.git
cd git-analyzer

# Build release binary
cargo build --release

# Binary is at target/release/git-analyzer
```

## Usage

```bash
# Basic scan of current repository
git-analyzer scan

# Scan with date range
git-analyzer scan --repo /path/to/repo --since "2024-01-01" --until "2024-12-31"

# Scan with custom thresholds and output file
git-analyzer scan --top 50 --threshold 4.5 --output report.json

# Scan all branches (not just HEAD); cherry-picked copies of a change are scored once
git-analyzer scan --all-branches

# Scan with identity normalization (alias file maps emails to canonical identity)
git-analyzer scan --aliases ./aliases.txt

# Rank actors by their worst commit
git-analyzer scan --all-branches --actor-ranking max_commit_score --output scan.json

# A wider net: two kinds of evidence are still required, at a lower score
git-analyzer scan --all-branches --threshold 2.5 --output scan.json

# Report on the score alone, as versions before schema mvp-006 did
git-analyzer scan --min-signal-kinds 1 --output scan.json

# Dump every commit with its score and signals, for filtering with jq
git-analyzer scan --all-branches --threshold 0 --top 100000000 --output all.json
```

Scan a clone, not an original you need to keep untouched: merge diffs write temporary objects under `.git/objects`.

### CLI Options

| Flag | Default | Description |
|------|---------|-------------|
| `--repo` | `.` | Path to Git repository |
| `--since` | - | Lower commit timestamp bound (any date `git log --since` accepts). Switches off `new_author` |
| `--until` | - | Upper commit timestamp bound |
| `--top` | 200 | Number of top suspicious commits to return |
| `--threshold` | 3.0 | Minimum score for inclusion (`0` includes every commit) |
| `--min-signal-kinds` | 2 | Different kinds of evidence a commit needs before it is reported (`1` reports on the score alone). Lowered, with a warning, when the active signals cover fewer kinds |
| `--first-commit-window` | 3 | First N commits treated as "first-time" activity |
| `--aliases` | - | Path to email alias mapping file |
| `--ci-allowlist` | - | Path to CI/bot email allowlist |
| `--sensitive-paths` | - | Path to custom sensitive path patterns |
| `--output` | stdout | Output JSON file path |
| `--all-branches` | false | Scan all branches and refs instead of just HEAD |
| `--keep-copies` | false | With `--all-branches`, score every cherry-picked copy of a change separately |
| `--actor-top-commits` | 5 | Top N suspicious commits per actor profile |
| `--actor-ranking` | `total_score` | Actor ranking: `total_score` or `max_commit_score` |
| `--no-merge-diff` | false | Do not compute what each merge commit itself introduced; merges then show no files |
| `--no-progress` | false | Disable progress bar output |
| `--enable-signal <NAME>` | - | Run only the named signal (repeatable) |
| `--disable-signal <NAME>` | - | Skip the named signal (repeatable) |
| `--list-signals` | - | List available signals and exit |

`--since` and `--until` limit the baselines as well as the scored commits, so a narrow window gives each author very little history to be compared against.

## Output Format

The tool outputs structured JSON. The full schema is in [docs/mvp-001.md](docs/mvp-001.md).

```json
{
  "schema_version": "mvp-006",
  "version": "0.1.0",
  "generated_at_unix": 1797601892,
  "repo": "/path/to/repo",
  "scan": {
    "since": null,
    "until": null,
    "top": 200,
    "threshold": 3.0,
    "min_signal_kinds": 2,
    "first_commit_window": 3,
    "aliases": null,
    "sensitive_paths": null,
    "output": "report.json",
    "actor_top_commits": 5,
    "actor_ranking": "total_score",
    "all_branches": true,
    "collapse_copies": true,
    "merge_diff": true
  },
  "stats": {
    "scanned_commits": 1234,
    "suspicious_count": 42,
    "held_back_count": 17,
    "copy_commits": 96,
    "actor_count": 15,
    "suspicious_actor_count": 6,
    "signed_commits": 310,
    "unparsed_numstat_lines": 0
  },
  "suspicious": [
    {
      "sha": "0123456789abcdef0123456789abcdef01234567",
      "author": { "name": "Dev Example", "email": "dev@example.com" },
      "committer": { "name": "Dev Example", "email": "dev@example.com" },
      "ts": "2024-06-15T10:22:00+02:00",
      "committer_ts": "2024-06-15T10:22:00+02:00",
      "signature": { "kind": "none", "key": null },
      "score": 4.0,
      "signal_kinds": ["target", "location"],
      "signals": [
        {
          "signal_type": "sensitive_path",
          "value": "paths=[.github/workflows/ci.yml(.github/workflows/*)] category=ci_cd prior_edits=0 repo_prior_edits=12 files=1",
          "weight": 2.0
        },
        {
          "signal_type": "file_ownership_anomaly",
          "value": "unfamiliar_ratio=1.00 dirs=[.github/workflows, infra/deploy] sensitive=1",
          "weight": 2.0
        }
      ],
      "summary": {
        "additions": 2,
        "deletions": 0,
        "files_changed": 2,
        "parents": ["89abcdef0123456789abcdef0123456789abcdef"],
        "message": "Tidy up the CI configuration"
      }
    }
  ],
  "actors": [
    {
      "canonical_email": "dev@example.com",
      "email_aliases": [],
      "total_score": 4.0,
      "max_commit_score": 4.0,
      "total_commits": 40,
      "suspicious_commit_count": 1,
      "first_seen": "2024-02-01T10:15:00+01:00",
      "last_seen": "2024-06-20T10:15:00+02:00",
      "signal_counts": { "sensitive_path": 1, "file_ownership_anomaly": 1 },
      "top_commits": [
        {
          "sha": "0123456789abcdef0123456789abcdef01234567",
          "score": 4.0,
          "ts": "2024-06-15T10:22:00+02:00",
          "signal_types": ["sensitive_path", "file_ownership_anomaly"]
        }
      ]
    }
  ]
}
```

Reading it:

- `score` is the sum of the signal weights. `signal_kinds` lists the different kinds of evidence behind it; a commit needs two to be reported.
- `stats.held_back_count` is how many commits reached the threshold on one kind of evidence and were left out. `--min-signal-kinds 1` shows them.
- A commit with `copy_of` repeats an older commit on another branch and is scored only on what is its own. The older commit lists its `copies`.
- `signature.kind` is `none`, `ssh`, `pgp`, `x509` or `other`. `signature.key` is the SSH public key or the PGP key ID the signature claims. Neither is verified.
- `stats.unparsed_numstat_lines` should be 0. Anything else means some file changes were not scored.
- `suspicious` is capped by `--top`; `stats.suspicious_count` is the full count.

## Configuration Files

### Alias File

Maps an email address to a canonical identity, one mapping per line in the form `alias_email=canonical_email`. Lines starting with `#` are comments.

```
# aliases.txt
jane.doe@personal.example=jane@company.example
jdoe@old-email.example=jane@company.example
bob.smith@mail.example=bob@company.example
```

Aliased identities share one baseline. Do not alias identities together when the question is whether they are the same person.

### CI Allowlist

Committer emails that should not trigger the author/committer mismatch signal (bots, CI systems). One email per line, matched exactly and case-insensitively. Commits from these accounts are still scanned and scored by every other signal.

```
# bots.txt
ci-bot@mycompany.example
41898282+github-actions[bot]@users.noreply.github.com
```

Built in: `noreply@github.com`, `github-actions[bot]@users.noreply.github.com`, `dependabot[bot]@users.noreply.github.com`, `renovate[bot]@renovatebot.com`.

### Sensitive Paths

Extra glob patterns for sensitive file detection, one per line in the form `pattern:category`. Valid categories are `ci_cd`, `credentials`, `build_script`, `dependency` and `editor_task`. Lines starting with `#` are comments.

```
# paths.txt
.buildkite/*:ci_cd
deploy/*.sh:build_script
config/secrets/*:credentials
vendor/modules.txt:dependency
```

These are added to the built-in patterns.

## How It Works

1. **First pass**: Scans all commits to build per-actor behavioral baselines (commit times, directories touched, change sizes, signing habits) and to count who edits the repository's sensitive files
2. **Second pass**: Scores each commit against the actor's baseline and against what came before it in the history
3. **Reporting**: Keeps commits whose score reaches the threshold on at least two kinds of evidence
4. **Aggregation**: Groups reported commits by actor and ranks by total score

This two-pass approach enables context-aware detection—what's normal for one developer may be suspicious for another.

Merge commits are read with `git log --diff-merges=remerge`, so a merge is scored on what the merge commit itself introduced, not on the branch it merged.

## Limits

- **Identity is self-declared.** Author and committer name and email are whatever the commit says. Actors are keyed on author email. Git records no hosting account and no pusher; the host's audit log is the authority for who pushed.
- **Signature data is unverified.** The tool reports whether a signature is present and which key it claims. It does not check the signature. Verify the commits that matter with git.
- **Baselines include the commit being scored.** Each commit is part of its own author's baseline, and so are all of that author's later commits. Authors with few commits are weakly covered.
- **The detection rate is unknown.** The tool is tested against 107 commits documented as malicious, from 11 incidents in 21 public histories (see [Testing against known-bad history](#testing-against-known-bad-history)). Scanned as those repositories are today, at default settings, it reports 17 of 31 labelled commits, in 3 of 9 incidents. The other 76 commits belong to two tag hijacks and no ref reaches them any more; with the hijacked tags pointed at them again and `--all-branches`, it reports all 76. Neither figure is a detection rate: the set holds only attacks whose commits are still public, 87 of the commits come from three campaigns, five of the 17 were picked out for the set by the same field a signal reads, and three more are reported only since a rule was changed after the test showed them missed.
- **One kind of evidence is not reported.** A commit that is only very large, or only committed long after it was written, is held back however high it scores. `stats.held_back_count` says how many; `--min-signal-kinds 1` lists them.
- **A copy is scored on little.** With `--all-branches`, a commit with the same author, author date, subject and exact content as an older commit is taken for a cherry-pick of it, and its own committer and commit date are not scored. The content is compared, so a commit that only looks the same in `git log` is not a copy. `--keep-copies` scores every commit separately.
- **Dates are self-declared too.** `new_author` measures how long an author has been around from author dates, so an identity can backdate its first commit and no longer count as new. `sensitive_path` reads the age of the project from author dates as well.
- **Refs only.** `--all-branches` covers what refs reach. Commits removed by a force-push are not scanned, and neither is a commit whose hijacked tag has since been deleted or moved back.
- **Merges of three or more branches look empty.** Git cannot show what such a merge changed by itself, so the tool scores it as having no files. Count them with `git rev-list --all --min-parents=3 --count` and read each with `git show -m --stat <sha>`.

## Testing Against Known-Bad History

`eval/known_bad.py` scans public repositories whose history holds a commit documented as malicious or forged and prints where each of those commits ranks and how many commits were reported in all. The cases are in `eval/known_bad.toml`, each label with its source: 21 histories from 11 incidents (event-stream, xz, The Great Suspender, minimap, php-src, colors.js, the Amazon Q extension, the reviewdog and Trivy tag hijacks, and the Megalodon and ForceMemo campaigns).

```bash
cargo build --release
uv run eval/known_bad.py run                 # 18 small histories, about 20 seconds after the first clone
uv run eval/known_bad.py run --slow          # adds php-src (a 700 MB clone, about 12 minutes) and two half-minute cases
uv run eval/known_bad.py run --case xz       # one case, whatever its tier
uv run eval/known_bad.py run --out after.json
uv run eval/known_bad.py compare eval/results/2026-12-22-first-edit-bonus.json after.json
```

Run it before and after changing a signal. It reports and does not assert: a labelled commit the tool misses is a result to read. The run ends with a summary by incident, because several histories hit by one attacker on one day are not independent evidence. The summary keeps two totals apart: repositories scanned as they are today, and the two cases scanned with rebuilt tags.

The Trivy and reviewdog commits are on no branch or tag today. The script fetches them by hash and points the hijacked tags at them again in its cache, so those two cases are scanned in the ref state the attack left, rebuilt from the published tag list. They last only as long as GitHub serves those unreachable commits or the cache under `target/` survives. A repository that has since been deleted is reported as unavailable and the run goes on.

The repositories are cloned bare into `target/known-bad/`, so none of their files is ever written out, and they are read only through git and the analyzer. Do not check one out or build it. In the Trivy and reviewdog caches the rebuilt tags point at the attackers' commits, whose files include a working secret stealer.

## Using It With an Agent

A Claude Code skill that explains how to run the tool and read its output is in [.claude/skills/git-analyzer/](.claude/skills/git-analyzer/).

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
