# git-analyzer

A supply chain security tool that scans Git repository history to detect anomalous and potentially malicious commits.

## Overview

git-analyzer identifies suspicious activity patterns in Git repositories that could indicate compromised accounts, unauthorized changes, or supply chain attacks. It analyzes commit metadata against per-actor behavioral baselines to surface commits that deviate from normal patterns.

The detection signals are based on academic research ([Anomalicious, ICSE 2021](https://arxiv.org/pdf/2103.03846)) and real-world supply chain attack analysis (tj-actions, GhostAction, Octopus Scanner).

The output is a ranked list of leads for an analyst, not a verdict. See [Limits](#limits).

## Features

The tool detects 11 anomaly signals:

| Signal | Description |
|--------|-------------|
| **size_outlier** | Commit is a statistical outlier for its author in additions, deletions, or files changed (one signal per commit) |
| **off_hours** | Commit made at a UTC hour that is unusual for that specific actor |
| **author_committer_mismatch** | Author and committer identities differ |
| **first_time_large_change** | Unusually large changes from new contributors |
| **sensitive_path** | Commits touching CI/CD configs, credentials, build scripts, or dependency files |
| **file_ownership_anomaly** | Commit is the actor's first in a directory, after at least 5 earlier commits elsewhere |
| **author_committer_time_gap** | Large time gap between author and committer timestamps |
| **binary_heavy** | Commits with high percentage of binary files |
| **merge_size_outlier** | Merge commit that itself introduces an unusual amount of content |
| **message_anomaly** | Commits with unusual message patterns (short, generic, fixup) |
| **unsigned_commit_anomaly** | Unsigned commit from an identity whose commits are normally signed |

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

# Scan all branches (not just HEAD)
git-analyzer scan --all-branches

# Scan with identity normalization (alias file maps emails to canonical identity)
git-analyzer scan --aliases ./aliases.txt

# Require more than a size signal alone, and rank actors by their worst commit
git-analyzer scan --all-branches --threshold 3.5 --actor-ranking max_commit_score --output scan.json

# Dump every commit with its score and signals, for filtering with jq
git-analyzer scan --all-branches --threshold 0 --top 100000000 --output all.json
```

Scan a clone, not an original you need to keep untouched: merge diffs write temporary objects under `.git/objects`.

### CLI Options

| Flag | Default | Description |
|------|---------|-------------|
| `--repo` | `.` | Path to Git repository |
| `--since` | - | Lower commit timestamp bound (any date `git log --since` accepts) |
| `--until` | - | Upper commit timestamp bound |
| `--top` | 200 | Number of top suspicious commits to return |
| `--threshold` | 3.0 | Minimum score for inclusion (`0` includes every commit) |
| `--first-commit-window` | 3 | First N commits treated as "first-time" activity |
| `--aliases` | - | Path to email alias mapping file |
| `--ci-allowlist` | - | Path to CI/bot email allowlist |
| `--sensitive-paths` | - | Path to custom sensitive path patterns |
| `--output` | stdout | Output JSON file path |
| `--all-branches` | false | Scan all branches and refs instead of just HEAD |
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
  "schema_version": "mvp-005",
  "version": "0.1.0",
  "generated_at_unix": 1797601892,
  "repo": "/path/to/repo",
  "scan": {
    "since": null,
    "until": null,
    "top": 200,
    "threshold": 3.0,
    "first_commit_window": 3,
    "aliases": null,
    "sensitive_paths": null,
    "output": "report.json",
    "actor_top_commits": 5,
    "actor_ranking": "total_score",
    "all_branches": true,
    "merge_diff": true
  },
  "stats": {
    "scanned_commits": 1234,
    "suspicious_count": 42,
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
      "signals": [
        {
          "signal_type": "sensitive_path",
          "value": "paths=[.github/workflows/ci.yml(.github/workflows/*)] touch_rate=0.025 files=1",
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

- `score` is the sum of the signal weights. A size signal alone reaches at most 3.0.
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

Extra glob patterns for sensitive file detection, one per line in the form `pattern:category`. Valid categories are `ci_cd`, `credentials`, `build_script` and `dependency`. Lines starting with `#` are comments.

```
# paths.txt
.buildkite/*:ci_cd
deploy/*.sh:build_script
config/secrets/*:credentials
vendor/modules.txt:dependency
```

These are added to the built-in patterns.

## How It Works

1. **First pass**: Scans all commits to build per-actor behavioral baselines (commit times, directories touched, change sizes, signing habits)
2. **Second pass**: Scores each commit against the actor's baseline to identify anomalies
3. **Aggregation**: Groups suspicious commits by actor and ranks by total score

This two-pass approach enables context-aware detection—what's normal for one developer may be suspicious for another.

Merge commits are read with `git log --diff-merges=remerge`, so a merge is scored on what the merge commit itself introduced, not on the branch it merged.

## Limits

- **Identity is self-declared.** Author and committer name and email are whatever the commit says. Actors are keyed on author email. Git records no hosting account and no pusher; the host's audit log is the authority for who pushed.
- **Signature data is unverified.** The tool reports whether a signature is present and which key it claims. It does not check the signature. Verify the commits that matter with git.
- **Baselines include the commit being scored.** Each commit is part of its own author's baseline, and so are all of that author's later commits. Authors with few commits are weakly covered.
- **No ground-truth evaluation yet.** The signals have not been measured against known-malicious commits, so the detection rate is unknown.
- **Refs only.** `--all-branches` covers what refs reach. Commits removed by a force-push are not scanned.
- **Merges of three or more branches look empty.** Git cannot show what such a merge changed by itself, so the tool scores it as having no files. Count them with `git rev-list --all --min-parents=3 --count` and read each with `git show -m --stat <sha>`.

## Using It With an Agent

A Claude Code skill that explains how to run the tool and read its output is in [.claude/skills/git-analyzer/](.claude/skills/git-analyzer/).

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
