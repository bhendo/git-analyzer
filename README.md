# git-analyzer

A supply chain security tool that scans Git repository history to detect anomalous and potentially malicious commits.

## Overview

git-analyzer identifies suspicious activity patterns in Git repositories that could indicate compromised accounts, unauthorized changes, or supply chain attacks. It analyzes commit metadata against per-actor behavioral baselines to surface commits that deviate from normal patterns.

The detection signals are based on academic research ([Anomalicious, ICSE 2021](https://arxiv.org/pdf/2103.03846)) and real-world supply chain attack analysis (tj-actions, GhostAction, Octopus Scanner).

## Features

The tool detects 10 anomaly signals:

| Signal | Description |
|--------|-------------|
| **size_outlier** | Commits with statistical outliers in additions, deletions, or files changed |
| **off_hours** | Commits made during unusual hours for that specific actor |
| **author_committer_mismatch** | Author and committer identities differ |
| **first_time_large_change** | Unusually large changes from new contributors |
| **sensitive_path** | Commits touching CI/CD configs, credentials, or dependency files |
| **file_ownership_anomaly** | Commits in directories the actor has never touched |
| **author_committer_time_gap** | Large time gap between author and committer timestamps |
| **binary_heavy** | Commits with high percentage of binary files |
| **merge_size_outlier** | Merge commits with unusual size characteristics |
| **message_anomaly** | Commits with unusual message patterns (short, generic, fixup) |

## Installation

Requires Rust 1.70+.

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
```

### CLI Options

| Flag | Default | Description |
|------|---------|-------------|
| `--repo` | `.` | Path to Git repository |
| `--since` | - | Lower commit timestamp bound |
| `--until` | - | Upper commit timestamp bound |
| `--top` | 200 | Number of top suspicious commits to return |
| `--threshold` | 3.0 | Minimum score for inclusion |
| `--first-commit-window` | 3 | First N commits treated as "first-time" activity |
| `--aliases` | - | Path to email alias mapping file |
| `--ci-allowlist` | - | Path to CI/bot email allowlist |
| `--sensitive-paths` | - | Path to custom sensitive path patterns |
| `--output` | stdout | Output JSON file path |
| `--all-branches` | false | Scan all branches instead of just HEAD |
| `--actor-top-commits` | 5 | Top N suspicious commits per actor profile |
| `--actor-ranking` | `total_score` | Actor ranking: `total_score` or `max_commit_score` |

## Output Format

The tool outputs structured JSON with four sections:

```json
{
  "scan": {
    "repo": "/path/to/repo",
    "since": "2024-01-01T00:00:00Z",
    "until": "2024-12-31T23:59:59Z"
  },
  "stats": {
    "commits_scanned": 1234,
    "suspicious_count": 42,
    "actor_count": 15
  },
  "suspicious": [
    {
      "sha": "abc123...",
      "author_email": "dev@example.com",
      "author_time": "2024-06-15T03:22:00Z",
      "message": "Update dependencies",
      "score": 8.5,
      "signals": [
        {"name": "off_hours", "weight": 2.0, "detail": "3am commit, only 2% historical activity"},
        {"name": "sensitive_path", "weight": 3.5, "detail": "modified .github/workflows/ci.yml"}
      ]
    }
  ],
  "actors": [
    {
      "email": "dev@example.com",
      "total_score": 24.5,
      "suspicious_commits": 3,
      "signal_counts": {"off_hours": 2, "sensitive_path": 1},
      "top_commits": ["abc123...", "def456..."]
    }
  ]
}
```

## Configuration Files

### Alias File

Maps multiple email addresses to a canonical identity:

```
# aliases.txt
jane@company.com jane.doe@personal.com jdoe@old-email.com
bob@company.com bob.smith@gmail.com
```

### CI Allowlist

Emails to exclude from analysis (bots, CI systems):

```
# bots.txt
github-actions[bot]@users.noreply.github.com
dependabot[bot]@users.noreply.github.com
renovate[bot]@users.noreply.github.com
```

### Sensitive Paths

Custom glob patterns for sensitive file detection:

```
# paths.txt
.github/workflows/*
**/secrets.*
deploy/**
```

## How It Works

1. **First pass**: Scans all commits to build per-actor behavioral baselines (commit times, file ownership, change sizes)
2. **Second pass**: Scores each commit against the actor's baseline to identify anomalies
3. **Aggregation**: Groups suspicious commits by actor and ranks by total score

This two-pass approach enables context-aware detection—what's normal for one developer may be suspicious for another.

## License

Apache License 2.0. See [LICENSE](LICENSE) for details.
