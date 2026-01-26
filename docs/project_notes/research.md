# Research Notes

This file documents research findings relevant to the git-analyzer project for reference across sessions.

## Signal Detection Research (2026-01-26)

### Key Finding: Anomalicious Framework

The most relevant academic work is **Anomalicious** (Microsoft Research, ICSE 2021), which provides a validated framework for detecting malicious commits using 5 factors:

1. **Outlier change properties** - We cover this with `size_outlier`
2. **Sensitive files** - Planned as `sensitive_path` (SIG-003) - CRITICAL PRIORITY
3. **File history/ownership** - Added as `file_ownership_anomaly` - CRITICAL PRIORITY
4. **Pull request context** - Out of scope (git-only tool)
5. **Contributor trust** - We cover this with `first_time_large_change` and `author_committer_mismatch`

**Results**: Anomalicious identified 53.33% of malicious commits while flagging <1% of commits in most repos.

### Key Finding: Attack Patterns

Real-world supply chain attacks consistently target:
- CI/CD configuration files (`.github/workflows/`, `.gitlab-ci.yml`)
- Dependency manifests (`package.json`, `Cargo.toml`)
- Build scripts (`Makefile`, `Dockerfile`)

The tj-actions attack (2025) and GhostAction campaign demonstrate these patterns.

### Key Finding: Contributor Attribution

NSF research found:
- 85.9% of projects vulnerable to contribution workflow abuse
- 95.4% of users never sign commits (GPG signature detection has limited value)
- 573,043 email addresses could be claimed to hijack historic contributions

This validates our focus on `author_committer_mismatch` and contributor trust signals.

### Signal Priority Assessment

Based on research:

| Priority | Signal | Research Support |
|----------|--------|------------------|
| Critical | `sensitive_path` | Core Anomalicious factor; #1 attack vector |
| Critical | `file_ownership_anomaly` | Core Anomalicious factor |
| High | `author_committer_time_gap` | Timestamp forensics |
| High | `binary_heavy` | Payload hiding |
| Medium | `message_anomaly` | Lower signal-to-noise |

### Research Sources

**Academic:**
- Anomalicious (ICSE 2021): https://www.microsoft.com/en-us/research/publication/anomalicious-automated-detection-of-anomalous-and-potentially-malicious-commits-on-github/
- SoK Supply Chain Taxonomy: https://oaklandsok.github.io/papers/ladisa2023.pdf
- NSF Attribution Research: https://par.nsf.gov/biblio/10608680

**Attack Analysis:**
- tj-actions (Unit 42): https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/
- GhostAction (GitGuardian): https://blog.gitguardian.com/ghostaction-campaign-3-325-secrets-stolen/

## Future Research Topics

- Entropy-based detection for obfuscated code (expensive but potentially valuable)
- Cross-repository attack correlation
- Temporal patterns in coordinated attacks
