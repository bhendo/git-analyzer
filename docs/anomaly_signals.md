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

## Implemented Signals

### size_outlier

Detects commits where size metrics are statistical outliers for the actor.

- **Metrics checked**: additions, deletions, files_changed
- **Trigger**: Value > 2 z-scores above actor's mean (per metric)
- **Weight**: The z-score value itself
- **Notes**: Package manager lockfiles are excluded from size calculations (see ADR-005)
- **Research**: Core factor in Anomalicious (ICSE 2021) - "outlier change properties"

### off_hours

Detects commits made during unusual hours for the actor based on their individual commit patterns.

Unlike fixed "office hours" detection, this signal adapts to each contributor's typical schedule. A developer who normally commits at 2am won't be flagged for late-night commits, but would be flagged for a 9am commit if that's unusual for them.

- **How it works**: Builds a per-actor histogram of commit times (by UTC hour) from baseline data, then calculates what percentage of the actor's commits occurred at each hour
- **Trigger**: Commit hour accounts for ≤5% of actor's historical commits
- **Requirements**: Actor must have ≥20 commits for signal to fire (ensures statistical significance)
- **Weight**: 1.0 standard, 1.5 if hour ratio ≤2% (very unusual time)
- **Example**: If a developer has 100 commits with 95 between 9am-6pm UTC, a 3am commit (1% ratio) triggers the signal with weight 1.5
- **Notes**: Uses UTC hour from author_time
- **Research**: Behavioral baseline deviation; used in enterprise GitHub anomaly detection

### author_committer_mismatch

Detects commits where author and committer identities differ after alias normalization.

- **Trigger**: Author email ≠ committer email (after alias resolution), and committer is not in CI allowlist
- **Weight**:
  - Base: 1.0
  - +1.0 if author has ≤1 commits (potential impersonation target)
  - +0.5 if committer has 0 commits (unknown committer)
- **CLI flags**: `--ci-allowlist` to specify additional bot emails to filter
- **Notes**: Default CI allowlist includes common bots (GitHub Actions, GitLab CI, etc.)
- **Research**: Impersonation is a key attack vector; tj-actions attack used disguised commits

### first_time_large_change

Detects unusually large changes made within an actor's first N commits.

- **Trigger**: Commit is within actor's first-commit window AND size > 2 z-scores above repo-wide first-commit baseline
- **Weight**: The z-score value
- **CLI flags**: `--first-commit-window` to configure N (default: 3)
- **Notes**: Package manager lockfiles excluded; compares against all actors' first commits, not just the individual
- **Research**: "Contributor trust" is a core Anomalicious factor

### sensitive_path

Detects commits that modify security-sensitive files or directories.

- **Trigger**: Commit modifies files matching sensitive path patterns
- **Default patterns**:
  - CI/CD (base weight 1.0): `.github/workflows/*`, `.gitlab-ci.yml`, `Jenkinsfile`, `.circleci/*`, `.travis.yml`
  - Dependencies (base weight 0.5): `package.json`, `Cargo.toml`, `requirements.txt`, `go.mod`, `*.lock`
  - Credentials (base weight 1.0): `*.pem`, `*.key`, `.env*`, `*secret*`, `*credential*`
  - Build scripts (base weight 1.0): `Makefile`, `build.sh`, `Dockerfile`, `docker-compose.yml`
- **Weight formula**:
  - `weight = base_weight + rarity_bonus`
  - rarity_bonus: +1.0 if actor's sensitive touch rate < 5%, +0.5 if < 10%, else 0.0
  - Final range: 0.5 to 2.0
- **CLI flags**: `--sensitive-paths` for user-provided patterns file (format: `pattern:category` per line)
- **Notes**: Categories are ci_cd, credentials, build_script, dependency
- **Research**: Octopus Scanner malware targeted build files; GhostAction targeted workflow files; core Anomalicious factor

### file_ownership_anomaly

Detects when a contributor modifies files in directories they have never touched before.

- **Trigger**: >50% of files in a commit are in unfamiliar directories (at depth 2, e.g., `src/auth/`)
- **Requirements**: Actor must have ≥5 commits for signal to fire (establishes meaningful baseline)
- **Weight**:
  - Base: 1.0
  - +1.0 if actor is within first-commit window (new contributor bonus)
  - +0.5 if unfamiliar files include sensitive paths
  - +0.5 if unfamiliar ratio > 80%
  - Final range: 1.0 to 3.0
- **Notes**: Root-level files are excluded from tracking; directories tracked at depth 2 (e.g., `src/auth`, `.github/workflows`)
- **Research**: Core Anomalicious factor ("file history" / "proportion of ownership"); low-privilege contributor suddenly touching auth code is suspicious

### author_committer_time_gap

Detects large delta between author_time and committer_time.

- **Trigger**: Gap between timestamps exceeds 7 days (604,800 seconds)
- **Weight**:
  - Formula: `1.0 + 0.5 * log2(gap_days / 7)`
  - Capped at 3.0 for extreme gaps
  - 7-day gap = 1.0, 14-day = 1.5, 56-day = 2.5
- **Notes**: Uses absolute value of gap (direction doesn't matter); skips if either timestamp cannot be parsed; no minimum commits required since this is a per-commit anomaly
- **Research**: Timestamp anomalies used in forensic analysis of compromised repos; can indicate rebased malicious commits or timestamp manipulation

### binary_heavy

Detects commits with a high ratio of binary files.

- **Trigger**: ≥50% of files in commit are binary (numstat "-" entries) AND commit has ≥2 files
- **Weight**:
  - Formula: `ratio * (1 + 0.5 * log2(binary_count))`
  - Capped at 3.0
  - Scales with both ratio and number of binary files
- **Notes**: Single-file commits are excluded to avoid false positives; binary files identified by `-` values in git numstat output
- **Research**: Binary files can hide malicious payloads and are harder to review; supply chain attacks often include compiled binaries or obfuscated artifacts

### merge_size_outlier

Detects merge commits with unusual size characteristics.

- **Trigger**: Commit is a merge (>1 parent) AND any size metric (additions, deletions, files_changed) is >2 z-scores above actor's mean
- **Weight**:
  - Formula: `max_zscore + 0.5` (merge bonus)
  - Capped at 3.0
  - Uses the highest z-score among all triggered metrics
- **Notes**: Includes parent count in signal output; supports octopus merges (3+ parents); malicious changes are often hidden in large merge commits that receive less scrutiny
- **Research**: Large merge commits are frequently rubber-stamped during code review; attackers may slip malicious changes into merge commits knowing they'll receive less attention

### message_anomaly

Detects commits with unusual message patterns.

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

#### unsigned_commit_anomaly (SIG-017)

Detects unsigned commits from actors who typically sign, or in repos where signing is the norm.

- **Rationale**: Signed commits provide cryptographic identity proof. An attacker with stolen credentials can spoof email fields but cannot forge a signature.
- **Trigger**: Actor who signs ≥80% of commits submits unsigned commit, or unsigned commit in repo where ≥70% are signed
- **Weight**: 1.0 base, +0.5 if actor normally signs, +0.5 if repo norm is signed (cap at 2.0)
- **Data**: Uses `%G?` format specifier (G=good, B=bad, U=untrusted, X=expired, Y=expired key, R=revoked, E=cannot check, N=none)
- **Notes**: CI allowlist applies (bots often don't sign); different from blanket "gpg_signature_missing" - only triggers on anomalies against actor/repo norms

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

### Constants (src/signals.rs)

- `MIN_SIZE_ZSCORE`: 2.0 - Minimum z-score to trigger size-based signals
- `MIN_FIRST_COMMIT_ZSCORE`: 2.0 - Minimum z-score for first-time large change
- `OFF_HOURS_RATIO`: 0.05 - Maximum ratio to consider "off hours"
- `MIN_COMMITS_FOR_HOUR_SIGNAL`: 20 - Minimum commits before off_hours can fire
- `OWNERSHIP_DIR_DEPTH`: 2 - Directory depth for file ownership tracking
- `UNFAMILIAR_THRESHOLD`: 0.5 - Minimum unfamiliar ratio to trigger file_ownership_anomaly
- `MIN_COMMITS_FOR_OWNERSHIP`: 5 - Minimum commits before file_ownership_anomaly can fire
- `TIME_GAP_THRESHOLD_SECS`: 604,800 - Minimum gap (7 days) to trigger author_committer_time_gap
- `BINARY_HEAVY_THRESHOLD`: 0.5 - Minimum binary file ratio (50%) to trigger binary_heavy
- `MIN_FILES_FOR_BINARY_SIGNAL`: 2 - Minimum files in commit before binary_heavy can fire
- `MERGE_SIZE_WEIGHT_BONUS`: 0.5 - Bonus weight added to merge commits with size outliers
- `MIN_MESSAGE_LENGTH`: 10 - Minimum message length (chars) before triggering short message signal
- `GENERIC_LARGE_COMMIT_ZSCORE`: 2.0 - Z-score threshold for considering a commit "large" (generic message check)
- `MIN_MESSAGE_LENGTH_ZSCORE`: 2.0 - Z-score threshold for message length deviation
- `MIN_COMMITS_FOR_LENGTH_SIGNAL`: 5 - Minimum commits before length_outlier can fire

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
  - Results: Identified 53.33% of malicious commits while flagging <1% of commits in most repos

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
