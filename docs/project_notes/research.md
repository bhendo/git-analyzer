# Research Notes

This file documents research findings relevant to the git-analyzer project for reference across sessions.

## Signal Detection Research (2026-01-26)

### Key Finding: Anomalicious Framework

The most relevant academic work is **Anomalicious** (Microsoft Research, ICSE 2021), which provides a validated framework for detecting malicious commits using 5 factors:

1. **Outlier change properties** - ✅ Implemented as `size_outlier`
2. **Sensitive files** - ✅ Implemented as `sensitive_path`
3. **File history/ownership** - ✅ Implemented as `file_ownership_anomaly`
4. **Pull request context** - Out of scope (git-only tool)
5. **Contributor trust** - ✅ Implemented as `first_time_large_change` and `author_committer_mismatch`

**Results**: Anomalicious identified 53.33% of malicious commits while flagging <1% of commits in most repos.

**Coverage**: We now implement 4 of 5 Anomalicious factors (all except PR context which requires GitHub API).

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

| Priority | Signal | Status | Research Support |
|----------|--------|--------|------------------|
| Critical | `sensitive_path` | ✅ Implemented | Core Anomalicious factor; #1 attack vector |
| Critical | `file_ownership_anomaly` | ✅ Implemented | Core Anomalicious factor |
| High | `author_committer_time_gap` | ✅ Implemented | Timestamp forensics |
| High | `binary_heavy` | ✅ Implemented | Payload hiding |
| High | `merge_size_outlier` | ✅ Implemented | Malicious changes hidden in large merges |
| Medium | `message_anomaly` | Planned | Lower signal-to-noise |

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
