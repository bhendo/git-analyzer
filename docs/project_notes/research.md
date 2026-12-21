# Research Notes

This file documents research findings relevant to the git-analyzer project for reference across sessions.

## Signal Detection Research (2026-01-26)

### Key Finding: Anomalicious Framework

The most relevant academic work is **Anomalicious** (Microsoft Research, ICSE 2021), which provides a validated framework for detecting malicious commits using 5 factors:

1. **Outlier change properties** - ✅ Implemented as `size_outlier`
2. **Sensitive files** - ✅ Implemented as `sensitive_path`
3. **File history/ownership** - ✅ Implemented as `file_ownership_anomaly`
4. **Pull request context** - Out of scope (git-only tool)
5. **Contributor trust** - ✅ Implemented as `first_time_large_change`, `author_committer_mismatch` and `unsigned_commit_anomaly`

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
  - Note (2026-12-18): `unsigned_commit_anomaly` is built around this. It only fires for identities that do sign (≥80% of ≥5 commits) and stays silent for everyone else, so it adds no noise in repos where nobody signs and has no coverage there either
- 573,043 email addresses could be claimed to hijack historic contributions

This validates our focus on `author_committer_mismatch` and contributor trust signals. Since 2026-12-18 every reported commit also carries its signature type and claimed key (unverified), so an analyst can compare keys across an identity's commits.

### Signal Priority Assessment

Based on research:

- Status note (2026-12-18): `file_ownership_anomaly` and `merge_size_outlier` were marked implemented below but never fired in real scans until the fixes logged in `bugs.md` on that date
- No ground-truth evaluation exists yet: detection rate against known-bad commits is unmeasured

| Priority | Signal | Status | Research Support |
|----------|--------|--------|------------------|
| Critical | `sensitive_path` | ✅ Implemented | Core Anomalicious factor; #1 attack vector |
| Critical | `file_ownership_anomaly` | ✅ Implemented | Core Anomalicious factor |
| High | `author_committer_time_gap` | ✅ Implemented | Timestamp forensics |
| High | `binary_heavy` | ✅ Implemented | Payload hiding |
| High | `merge_size_outlier` | ✅ Implemented | Malicious changes hidden in large merges |
| Medium | `message_anomaly` | ✅ Implemented | Lower signal-to-noise; supporting signal |
| Medium | `unsigned_commit_anomaly` | ✅ Implemented (2026-12-18) | Identity spoofing; only informative where identities sign |

### Research Sources

**Academic:**
- Anomalicious (ICSE 2021): https://arxiv.org/pdf/2103.03846
- SoK Supply Chain Taxonomy: https://oaklandsok.github.io/papers/ladisa2023.pdf
- NSF Attribution Research: https://par.nsf.gov/biblio/10608680

**Attack Analysis:**
- tj-actions (Unit 42): https://unit42.paloaltonetworks.com/github-actions-supply-chain-attack/
- GhostAction (GitGuardian): https://blog.gitguardian.com/ghostaction-campaign-3-325-secrets-stolen/

## Signal Weight Normalization Research (2026-01-26)

### Key Finding: 3-Sigma Rule for Anomaly Thresholds

The **three-sigma rule** (3σ rule) is a well-established statistical heuristic for outlier detection:

- 99.7% of normally distributed data falls within 3 standard deviations of the mean
- Data points with z > 3 are conventionally considered "critical anomalies"
- This threshold appears consistently across domains (manufacturing QC, IT operations, scientific research)

**Implication for git-analyzer**: Capping weights at 3.0 aligns with the established threshold where a value is definitively anomalous. Beyond z=3, we have high statistical confidence - additional z-score magnitude provides diminishing diagnostic value.

### Key Finding: Ensemble Score Combination

Research on combining multiple anomaly detectors shows:

- **Domination problem**: When combining heterogeneous detectors, unbounded scores from one detector can dominate the ensemble, "limiting effective utilization of diversity"
- **Normalization requirement**: Z-normalization to a common bounded range is standard practice before combining detector outputs
- **Fairness**: Research proposes "combination parity" - ensuring all detectors contribute meaningfully to final scores

**Implication for git-analyzer**: Our signals are heterogeneous detectors. Unbounded `size_outlier` z-scores (which can reach 10+) dominate the total score, drowning out meaningful signals from other detectors. Capping at 3.0 ensures each signal type contributes proportionally.

### Key Finding: Actionable Thresholds

From IT operations research on anomaly severity:
- z > 1σ: minor anomaly
- z > 2σ: major anomaly
- z > 3σ: critical anomaly

Beyond "critical," additional severity gradations provide minimal additional actionable value - the response is the same (investigate immediately).

### Research Sources

- [68-95-99.7 Rule (Wikipedia)](https://en.wikipedia.org/wiki/68%E2%80%9395%E2%80%9399.7_rule)
- [3σ-Rule for Outlier Detection from Geodetic Adjustment](https://www.researchgate.net/publication/273369808_3sigma-Rule_for_Outlier_Detection_from_the_Viewpoint_of_Geodetic_Adjustment)
- [Z-Score and 3-Sigma Rule in IT Operations (LinkedIn)](https://www.linkedin.com/pulse/anomaly-detection-use-z-score-3-sigma-rule-operations-pandey-sxwuc)
- [Ensemble Methods for Anomaly Detection (Syracuse University)](https://surface.syr.edu/etd/817/)
- [Study on Anomaly Detection Ensembles (ScienceDirect)](https://www.sciencedirect.com/science/article/pii/S1570868316301240)
- [Combination Fairness in Outlier Detection Ensembles](https://www.sciencedirect.com/science/article/abs/pii/S0020025523009222)

## Future Research Topics

- Ground-truth evaluation against planted or known-malicious commits (detection rate vs flag rate)
- Leave-one-out baselines, since each commit is currently part of its own baseline
- Per-identity signals for timezone-offset change and signing-key change
- Entropy-based detection for obfuscated code (expensive but potentially valuable)
- Cross-repository attack correlation
- Temporal patterns in coordinated attacks
