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

### CLI Flags

**Scan command flags:**
- `--repo` - Path to git repository (default: ".")
- `--since` - Lower bound for commit timestamps
- `--until` - Upper bound for commit timestamps
- `--top` - Number of top suspicious commits (default: 200)
- `--threshold` - Minimum score for inclusion (default: 3.0)
- `--first-commit-window` - First N commits treated as "first-time" (default: 3)
- `--aliases` - Path to alias file mapping identities
- `--ci-allowlist` - Path to CI/bot email allowlist
- `--sensitive-paths` - Path to custom sensitive path patterns
- `--output` - Output file path (stdout if omitted)
- `--actor-top-commits` - Top N suspicious commits per actor profile (default: 5)
- `--actor-ranking` - Actor ranking metric: "total_score" or "max_commit_score" (default: "total_score")
- `--all-branches` - Scan all branches and refs instead of just HEAD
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

**Implemented (10 signals):**
- `size_outlier` - Statistical outliers in commit size metrics
- `off_hours` - Commits during unusual hours for the actor
- `author_committer_mismatch` - Author/committer identity differences
- `first_time_large_change` - Large commits from new contributors
- `sensitive_path` - Commits touching CI/CD, credentials, build files
- `file_ownership_anomaly` - Commits in unfamiliar directories
- `author_committer_time_gap` - Large gap between author and committer timestamps
- `binary_heavy` - Commits with high ratio of binary files
- `merge_size_outlier` - Merge commits with unusual size characteristics
- `message_anomaly` - Commits with unusual message patterns (short, generic, length deviation)

### Signals Module Structure

The signals code lives in `src/signals/` as a module directory (see ADR-007):

**Core files:**
- `src/signals/mod.rs` - SignalDetector trait (with `name()`, `description()`, `detect()`), CommitContext struct, shared helpers, `default_detectors()` factory, `DetectorRegistry` struct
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

**Adding a new signal:**
1. Create `src/signals/new_signal.rs` with detector struct + SignalDetector impl + tests
2. Add `mod new_signal;` to `src/signals/mod.rs`
3. Add `pub use new_signal::NewSignalDetector;` to re-exports
4. Register in `default_detectors()` function
