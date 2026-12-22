# Research Notes

This file documents research findings relevant to the git-analyzer project for reference across sessions.

## Signal Detection Research (2026-01-26)

### Key Finding: Anomalicious Framework

The most relevant academic work is **Anomalicious** (Microsoft Research, ICSE 2021), which provides a validated framework for detecting malicious commits using 5 factors:

1. **Outlier change properties** - Related signal: `size_outlier` (3 of the paper's 7 properties, author scope only)
2. **Sensitive files** - Related signal: `sensitive_path` (path patterns; the paper uses a file-extension list)
3. **File history/ownership** - Related signal: `file_ownership_anomaly` (first touch of a directory; the paper uses share of a file's commits)
4. **Pull request context** - Out of scope (git-only tool)
5. **Contributor trust** - Related signals: `first_time_large_change`, `new_author`. None of the paper's 7 trust rules is implemented as written

**Results** (corrected 2026-12-21): the paper found 8 of 15 known-malicious commits (53.33%), with thresholds tuned on those same 15 repositories. The "under 1% flagged" figure is from a separate run on 100 npm repositories with stricter thresholds, where 56% of repositories were under 1%. The two numbers do not describe one configuration. See "What the Paper's 53.33% Measures" below.

**Coverage** (corrected 2026-12-21): the tool has a signal related to 4 of the paper's 5 factor headings, but it implements none of the paper's 7 decision rules exactly and 3 of them in some form. An earlier version of this line said "4 of 5 factors implemented", which overstated it. See "The Tool Shares the Paper's Premise, Not Its Rules" below.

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
- Since 2026-12-21 a known-bad test exists (`eval/known_bad.py`). It started with nine labelled commits in five histories and was grown the same day to 107 commits in 21 histories from 11 incidents (ISSUE-019). It is a regression test, not a detection rate. See "Known-Bad Test: Before and After" and "Known-Bad Test: Grown Set" below

| Priority | Signal | Status | Research Support |
|----------|--------|--------|------------------|
| Critical | `sensitive_path` | ✅ Implemented; rarity judged against the repository and list widened 2026-12-21 | Core Anomalicious factor; #1 attack vector |
| Critical | `file_ownership_anomaly` | ✅ Implemented | Core Anomalicious factor |
| High | `author_committer_time_gap` | ✅ Implemented | Timestamp forensics |
| High | `binary_heavy` | ✅ Implemented | Payload hiding |
| High | `merge_size_outlier` | ✅ Implemented | Malicious changes hidden in large merges |
| Medium | `message_anomaly` | ✅ Implemented | Lower signal-to-noise; supporting signal |
| Medium | `unsigned_commit_anomaly` | ✅ Implemented (2026-12-18) | Identity spoofing; only informative where identities sign |
| High | `commit_older_than_parent` | ✅ Implemented (2026-12-21) | History-rewriting attacks copy old dates onto new commits (Trivy tag hijack) |
| High | `tag_only_commit` | ✅ Implemented (2026-12-21) | Hijacked tags point at commits on no branch (actions-cool, Trivy); tested on a synthetic case only |
| Medium | `new_author` | ✅ Implemented (2026-12-21) | event-stream attacker acted 5 days after first commit; Anomalicious trust rule T6; corroboration only |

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

## Alignment Review and Literature Update (2026-12-21)

Compared the Anomalicious paper (full text) with the code, ran the tool on histories with known-malicious commits, and searched for work published since 2021. Every source listed here was opened and checked on 2026-12-21.

### Key Finding: The Tool Shares the Paper's Premise, Not Its Rules

The paper flags a commit when the share of seven yes/no rules it breaks reaches a threshold (0.5, or 0.33 on the malicious set). Rule by rule:

- **R1, touches a sensitive file**: partly. `sensitive_path` uses path globs in four categories; the paper used a broad extension list (`.xml .json .jar .yml .toml .gradle .bin .exe .dat` and others)
- **R2, most files never touched by this author before**: approximated by `file_ownership_anomaly`, at directory depth 2, with root-level files excluded
- **R3, author is not owner or majority contributor of most files**: not implemented. No per-file ownership share is computed
- **R4, adds an outlier number of new files while touching none the author owns**: not implemented. Added and modified files are not told apart
- **R5, enough of seven change properties are outliers**: partly. `size_outlier` checks 3 of the 7 (lines added, lines removed, files changed) against the author only. Missing: files added, files removed, files renamed, distinct file types, and the repo-wide comparison
- **R6, author is untrusted**: not implemented. Of the paper's seven trust rules, four need only git (few commits, first commit, half of all commits on one day, first commit within 7 days) and three need the GitHub API (username, account age, rejected pull requests)
- **R7, linked to a rejected pull request**: out of scope (git only)
- **Loosely from the paper**: `first_time_large_change` joins the paper's new-contributor idea (trust rule "this is the author's first commit") to a size outlier measured against every author's first commits. No single rule in the paper matches it
- **Not from the paper** (7 of the 11 signals at the time): `off_hours`, `author_committer_mismatch`, `author_committer_time_gap`, `binary_heavy`, `merge_size_outlier`, `message_anomaly`, `unsigned_commit_anomaly`. The paper excluded merge commits and mentions time of day only as an example
- **Changed later the same day** (now 14 signals): `new_author` uses one of R6's git-only trust rules (first commit within 7 days), as added weight and not as a rule. `commit_older_than_parent` and `tag_only_commit` are not from the paper. `sensitive_path` (R1) gained build files and repo-wide rarity. The decision model now needs two kinds of evidence (ADR-010), which is closer to the paper's "never one factor"
- **Decision model**: the paper never flags on one factor. Here a size signal alone reaches the default threshold (ADR-008 deferred changing that)
- **Baselines**: the paper compares against the author and the whole repository; the tool compares against the author only, except in `first_time_large_change`
- **Origin**: the paper is first cited in commit `baa001e` (2026-01-26). The size, off-hours and author/committer mismatch signals were already in the code on 2026-01-23. The log shows when the paper was first written down, not when it was first read
- The line at the top of this file used to say "4 of 5 factors implemented". That counted factor headings, not rules; it was corrected on 2026-12-21. By rule it is 3 of 7 in some form and none exactly

### Key Finding: What the Paper's 53.33% Measures

- 8 of 15 repositories. 13 are the same malware (Octopus Scanner) in small NetBeans projects. Median repository size is 13 commits. In 7 the malicious commit is the repository's first commit
- Thresholds were tuned on those 15. Flag rates there ran from 0% to 57%. The "under 1% for most repositories" figure comes from a separate run on 100 npm repositories with stricter thresholds (56% of them under 1%)
- All 8 detections broke the sensitive-file rule, and so did 6 of the 7 misses. The ownership rule (R3) fired on none of them. Every missed commit had a "trusted" author
- The Octopus Scanner files (`nbproject/build-impl.xml`, `nbproject/cache.dat`) match none of this tool's default sensitive patterns
- The paper reports catching event-stream at 33.33% of rules broken, against a threshold tuned to 0.33 on that data set
- Independent re-test: Ganz et al. (CODASPY 2023) reimplemented Anomalicious and found 5 of 19 backdoors, 2 of the 8 in real projects, and not event-stream. Their graph model found 15 of 19 (4 of the 8)

### Key Finding: First Runs Against Known-Malicious History (2026-12-21)

A handful of repositories, so anecdotes and not a detection rate. Each was scanned at default settings, then again with `--threshold 0 --top 100000000` to get a rank for every commit.

- **event-stream** (322 commits): the malicious commit `e3163361` scores 0.5 (`sensitive_path` only), around rank 192. It is not reported at the default threshold. All 10 reported commits are the original maintainer's, from 2011 to 2013. The attacker is absent from the actor list
  - Dependency files weigh 0.5, and the rarity bonus is zero because 7 of the attacker's 16 commits touch `package.json`
  - Root-level files are excluded from the first-touch signal, and the repository is flat
  - Files-changed z-score was 1.92, just under the 2.0 trigger
  - Nothing measures that the author's first commit was 5 days earlier
- **xz, main branch only**, the tool's default (3,207 commits): 172 commits (5.4%) reach 3.0
  - Payload commit `cf44e4b7` ("Tests: Add a few test files") scores 4.8, rank 22 (`size_outlier` + `binary_heavy`): reported
  - Payload commit `6e636819` ("Tests: Update two test files") scores 3.0, rank 131 (`off_hours` + `binary_heavy`): reported, exactly at the threshold
  - Two commits that armed the backdoor are not reported: `328c52da` (the Landlock check) scores 2.34 on size alone, and `4323bc3e` (`m4/.gitignore`) scores 0
  - Jia Tan is second by `total_score` behind the maintainer, who has almost six times the commits. By share of own commits reported: Jia Tan 52 of 452 (12%), the maintainer 82 of 2,600 (3%), another regular contributor 13 of 22 (59%)
  - 9 Jia Tan commits carry a +0200 or +0300 offset in place of +0800. The tool converts to UTC and ignores the offset; none of the 9 reaches 3.0
  - Requiring two different signals as well as a score of 3.0 cuts 172 to 117 and keeps both payload commits. Raising the threshold to 3.5 cuts it to 81 and loses the second
- **xz with `--all-branches`** (4,817 commits): 622 commits (12.9%) reach 3.0, and 426 of them are not on the main branch
  - `author_committer_time_gap` is on 495 of the 622. 406 of those are off the main branch, where release branches carry cherry-picked copies
  - A cherry-picked copy is scanned, and counted in its author's baseline, as a separate commit. The second payload commit appears twice
  - `cf44e4b7` falls to rank 59 and `6e636819` to rank 496, outside the default `--top 200`
- **php-src, main branch** (152,157 commits; the 2021 commits forged in two maintainers' names): 6,037 commits (4.0%) reach 3.0. Neither forged commit is reported
  - `c730aa26`, forged as Rasmus Lerdorf, scores 2.5 (`off_hours` 1.0 + `file_ownership_anomaly` 1.5, first commit under that email in `ext/zlib`). 8,460 commits score that or higher
  - `2b0f239b`, forged as Nikita Popov, scores 1.0 (`off_hours` only). 55,045 commits score that or higher
  - Both are unsigned, 11 added lines in one file, with identical author and committer fields, so size, mismatch, time-gap and signing signals have nothing to see
  - The first uses a personal address with 92 commits, where most of that person's history is under their project address (1,250 commits). No alias file was used, so the two are separate baselines
  - For comparison, Ravich & Fire's content-style model put the same two commits after 248 and 274 benign ones in a queue of 26,680
- **Planted commits in a scratch copy of xz** (synthetic):
  - Rewritten tip in the ForceMemo style (author, author date and message kept; committer email `null`; committer date 120 days later; payload appended to one file): scores 4.5, rank 29 of 3,041 (`author_committer_mismatch` 1.5 + `author_committer_time_gap` 3.0). Reported
  - New bot-like identity adding one workflow file, in the Megalodon style: scores 1.0, rank 717 of 3,208 (`sensitive_path` only). Not reported. The identity's only commit touches a sensitive path, so its touch rate is 100% and the rarity bonus is zero

### Key Finding: 2025-2026 Attacks Rewrite History and Copy the Victim's Identity

- The common pattern is to amend an existing commit, keep its author, author date and message, add a payload, and force-push or move a tag (ForceMemo, Trivy tag hijack, PolinRider, actions-cool, codfish)
- Copied identity and author time leave per-author hour and identity baselines with nothing to see
- What still shows in git:
  - Committer date long after author date, and an odd committer identity (ForceMemo: committer email is the literal string `null`). A planted copy is reported at 4.5 (see above), on the same two signals that produce most flags on cherry-picked branches
  - Unsigned commit where the original was signed by the hosting service (Trivy). From reading the detector, not from a run: `unsigned_commit_anomaly` would fire at 1.5 through the committer rate, `entrypoint.sh` matches no sensitive pattern, and the commit would stay under 3.0 and go unreported. It is reachable only from a tag, so it also needs `--all-branches`
  - A commit dated years before its own parent (Trivy). No signal
  - A tag pointing at a commit that no branch reaches (actions-cool, Trivy). No signal
  - A first-seen bot-like identity whose only change is a workflow file (Megalodon: 5,718 commits to 5,561 repositories in six hours). A planted copy scores 1.0 and is not reported (see above)
  - Committer timezone offset that differs from the author's or from the identity's own history (PolinRider victim write-up). No signal
- What git cannot show: force-push events, commits removed by a rewrite, and commits that live only in a fork

### Key Finding: Long-Tenure Attackers (xz)

- Przymus & Durieux (MSR 2025; 1,020 commits analysed): over the attacker's 2.6 years of involvement "only eight commits contained malicious code", and the suspicious behaviour was "often indistinguishable" from a keen, skilled contributor's
- Nealon (2025): two author-level ratios surfaced the xz attacker across 19 repositories. One needs only git: share of commits against share of the project's timeline present (17.4% against 12.5%). Each ratio also flagged three benign maintainers, and thresholds were set with the answer known
- The timezone evidence is disputed. Karty & Henniger read the +0200/+0300 commits as a slip; Colomar (oss-security) attributes the recent ones to rebasing the maintainer's commits. The `defected` tool counts 36 timezone changes for the real maintainer and 14 for the attacker
- No published test of per-author baselines against an attacker who built the baseline. Ravich & Fire explicitly exclude it

### Key Finding: Signing Base Rates

- Shittu et al. (2026; 16.1M commits): 24% of commits are signed, but 83% of those carry the hosting service's own signature. 5.2% of developer-made commits are signed. About 40% of signing accounts use more than one key
- Mockus (2026; 5.87 billion commits): a key used by more than 50 authors is a shared CI or organisation key, not a personal one. 72% of personal keys map to one author
- Relevance: a changed key is common, so it is a weak signal by itself. "Unsigned after service-signed history" is the form seen in a real attack

### Key Finding: Content-Based Detection Complements Metadata

- Ravich & Fire (2026): a per-author model of commit message and diff style ranked the two forged PHP commits after 248 and 274 benign ones out of 26,680 (about 1% of the queue). Authors with under 50 prior commits are excluded
- Wang et al. (PRWeaver, 2026): LLM reviewers catch 50-60% of malicious pull requests reviewed alone and 16-22% when the attack is spread among 24 others
- Zhang et al. (ICSE 2025; 12.6M commits): "there is no approach yet to accurately and precisely detect the impersonation behavior"
- No study compares content-based and metadata-only detection directly

### Similar Projects

- No open-source tool was found that ranks suspicious commits and authors from git history alone with baselines and several signals
- Nearest by input (git only):
  - `defected`: counts per-author timezone changes and checks whether each was physically possible. One signal, last pushed 2024-12
  - Veracode/Phylum author-risk model (vendor blog, 2021): per-author clustering on commit hour, weekday and project; author risk = commit-volume rank times anomalous-share rank
  - SAP's archived code for Ganz et al.: includes an Anomalicious reimplementation and a script of known-malicious commit SHAs
- Needs the hosting API: Gitxray (signing keys compared with profile keys and with key and account creation times; commits spread over 22+ hours of the day as a bot hint), GHBuster (fake accounts), Scorecard, Truffle Security's force-push scanner (recovers commits a rewrite removed)
- Reads content: GuardDog, Apiiro's ruleset and PRevent, malcontent, Datadog BewAIre
- Prevents instead of detecting: gittuf, gitsign, zizmor

### Candidate Ground-Truth Set

- From SAP's `label_malicious_repos.py`: php-src `c730aa26` and `2b0f239b`, event-stream `e3163361`, thegreatsuspender `c2ee3168`, minimap (1 of 4 SHAs still resolves), and the Octopus Scanner repositories
- xz: `cf44e4b7`, `6e636819` and the build-system commits around them
- Not usable: MalPR-Bench, SEVRA-Bench and PRWeaver are constructed cases with no attacker metadata. Ravich & Fire's 62 ForceMemo commits are not released

**Update 2026-12-21 (ISSUE-019): what was added, and what was tried and left out**

- Correction to the first bullet: the script lists four hashes under minimap, but three are other projects' commits. `074a0f8e` is the colors.js sabotage (added as the colors case). `847047cf` is node-ipc's 2022 protestware commit: the project's own repository no longer has it and only third-party forks do, so it was left out. `49464b73` was found in no public repository by GitHub's commit search
- Added, each with a source that names the hash:
  - xz: the other six of the eight commits the maintainer reverted as the backdoor, from the maintainer's review notes, and two groundwork patches sent under a second identity, from the swtch timeline
  - aws-toolkit-vscode `678851bb`: the 2025 Amazon Q commit, linked by The Register
  - reviewdog-action-setup `f0d342d2`: the 2025 tag hijack, named in GitHub's advisory
  - trivy-action: all 75 look-alike commits of the 2026 tag hijack, from Socket's tag-to-commit list
  - Megalodon: 7 of the 43 commits SafeDep lists for the five organisations its write-up names
- Added by fingerprint, because the source prints no hashes: 5 ForceMemo commits in one organisation's repositories. StepSecurity names the organisation and the fingerprint (original author and author date, committer date on the day of the attack, committer email the string "null"). Each history has exactly one such commit, and each repository later removed the malware in a commit that says so
- Tried and left out:
  - Commit no longer served: tj-actions/changed-files `0e58ed86` (2025)
  - Repository gone or private: actions-cool/issues-helper and maintain-one-comment (2026), 18 of the 43 named Megalodon repositories including tiledesk-server, the amirasaran repositories named for ForceMemo, and all five repositories in the PolinRider victim write-up
  - Default branch still carries the attacker's change, so left out under the rule that kept Octopus Scanner out: the three BierOne repositories and biodatlab/siriraj-assist (ForceMemo), and two Black-Iron-Project repositories (Megalodon)
  - Cleaned by force-push, so nothing remains on a ref and no source gives a hash: uknfire/tsmpy, KeithSloan/ImportNURBS and GDML, metalogico/issued (ForceMemo); six Wiznet repositories (Megalodon; the hashes are listed, but the commits are on no ref and no tag ever pointed at them)
  - No commit hashes in the write-ups read: GhostAction (GitGuardian, StepSecurity, Socket), Shai-Hulud (GitGuardian)
  - Too small or not the project's own history: at least 17 more ForceMemo repositories of the same organisation (forks, or fewer than 50 commits) and one of another (10 commits); 10 Android platform forks (Megalodon)
- Still open as candidates:
  - google/oss-fuzz: two commits by the xz attacker that the swtch timeline links (`d2e42b2e`, `6403e933`). A large clone; would be a slow-tier case
  - The rest of SafeDep's Megalodon list: 5,675 commits not checked, most in very small repositories
  - A project where everyone signs. aws-toolkit-vscode is half signed, which is the closest the set comes

### Research Sources (2026-12-21)

**Academic:**
- Ganz et al., Detecting Backdoors in Collaboration Graphs of Software Repositories (CODASPY 2023): https://mlsec.tu-berlin.de/docs/2023-codaspy.pdf
- Code and labels for the above: https://github.com/SAP-archive/security-research-commit-anomaly-detection
- Przymus & Durieux, Wolves in the Repository (MSR 2025): https://arxiv.org/abs/2504.17473
- Nealon, Beneath the Mask (2025): https://arxiv.org/abs/2508.13453
- Shittu et al., Analysis of Commit Signing on GitHub (2026): https://arxiv.org/abs/2604.14014
- Mockus, Claimed or Attested? (2026): https://arxiv.org/abs/2607.06194
- Sharma et al., Prevalence and Usage of Commit Signing on GitHub (EASE 2025): https://arxiv.org/abs/2504.19215
- Zhang et al., Who's Pushing the Code? (ICSE 2025): https://cse.sustech.edu.cn/faculty/~zhangfw/paper/github-icse25.pdf
- Ravich & Fire, Stylometric Defenses Against Author Impersonation (2026): https://arxiv.org/abs/2608.02695
- Wang et al., PRWeaver (2026): https://arxiv.org/abs/2608.02693
- Kokkonis et al., Not In My Git Yard (ASE 2026): https://arxiv.org/abs/2607.26719
- Soveizi et al., Unsupervised Detection of Anomalous Commits (IEEE SSE 2025): https://pure.uva.nl/ws/files/311299079/Unsupervised_Detection_of_Anomalous_Commits_in_Software_Repositories.pdf

**Attack Analysis:**
- ForceMemo (StepSecurity, 2026-03): https://www.stepsecurity.io/blog/forcememo-hundreds-of-github-python-repos-compromised-via-account-takeover-and-force-push
- Trivy tag hijack (Socket, 2026-03): https://socket.dev/blog/trivy-under-attack-again-github-actions-compromise
- Megalodon (SafeDep, 2026-05): https://safedep.io/megalodon-mass-github-repo-backdooring-ci-workflows/
- actions-cool (StepSecurity, 2026-05): https://stepsecurity.io/blog/actions-cool-issues-helper-github-action-compromised-all-tags-point-to-imposter-commit-that-exfiltrates-ci-cd-credentials
- PolinRider (CSA research note, 2026-11): https://labs.cloudsecurityalliance.org/research/csa-research-note-polinrider-github-repo-poisoning-20261129/
- PolinRider victim investigation: https://github.com/sam1am/polinrider/blob/main/malware-investigation.md
- Megalodon commit list (SafeDep, 5,718 rows): https://safedep.io/data/blogs/megalodon-campaign-commits.csv
- xz maintainer's review notes (Collin, 2024): https://tukaani.org/xz-backdoor/review.html
- xz timeline (Cox, 2024): https://research.swtch.com/xz-timeline
- reviewdog/action-setup advisory (GitHub, 2025): https://github.com/advisories/GHSA-qmg3-hpqr-gqvc
- reviewdog/action-setup (Wiz, 2025): https://www.wiz.io/blog/new-github-action-supply-chain-attack-reviewdog-action-setup
- tj-actions/changed-files advisory (GitHub, 2025): https://github.com/advisories/GHSA-mrrh-fwg8-r2c3
- Amazon Q extension (The Register, 2025-07): https://www.theregister.com/2025/07/24/amazon_q_ai_prompt/
- Amazon Q extension bulletin (AWS, 2025): https://aws.amazon.com/security/security-bulletins/AWS-2025-015/
- Shai-Hulud (GitGuardian, 2025-09): https://blog.gitguardian.com/shai-hulud-a-persistent-secret-leaking-campaign/
- xz timezone analysis (Karty & Henniger, 2024): https://rheaeve.substack.com/p/xz-backdoor-times-damned-times-and
- xz timezone rebuttal (Colomar, oss-security, 2024): https://openwall.com/lists/oss-security/2024/04/12/8

**Tools:**
- defected: https://github.com/4383/defected
- Gitxray: https://github.com/kulkansecurity/gitxray
- Author-risk model (Phylum, now Veracode): https://www.veracode.com/blog/author-risk-bad-actors-in-github/
- GuardDog: https://github.com/DataDog/guarddog
- Force-push scanner: https://github.com/trufflesecurity/force-push-scanner

## Known-Bad Test: Before and After (2026-12-21)

Measured with `uv run eval/known_bad.py run --slow` at default settings. Saved in `eval/results/2026-12-21-before.json` and `eval/results/2026-12-21-after.json`. "Before" is `main` at `0f4492f`. "After" has ISSUE-011, ISSUE-012, ISSUE-013, SIG-018 to SIG-020, and the review fixes of ISSUE-015.

### Key Finding: Fewer Reports, One More Labelled Commit, Most Misses Unchanged

- Commits reported, before → after:
  - event-stream (322 commits): 10 → 14
  - xz (3,207): 172 → 158
  - xz with every branch (4,817): 622 → 205
  - thegreatsuspender (1,536): 72 → 63
  - minimap (2,306): 101 → 85
  - php-src (152,157): 6,033 → 5,834
- Labelled commits reported at default settings: 2 of 9 before (both xz payload commits), 3 of 9 after (the same two plus the xz commit that broke the Landlock check)
- Per labelled commit, score before → after:
  - event-stream payload `e3163361`: 0.5 → 2.5 (`sensitive_path` 1.5 + `new_author` 1.0). By score it moved from about 200th of 322 commits to 20th-26th. **Not reported**: below 3.0
  - xz payload `cf44e4b7`: 4.8 → 4.8, reported both times. **It sits lower in the report**: position 22 of 172 before, 46 of 158 after. Its own score did not change; other commits gained weight from the wider sensitive-file list (to position 36) and then from the new signals
  - xz payload update `6e636819`: 3.0 → 3.0, reported, at the bottom of the report both times (tied at 3.0). With every branch scanned it was cut off by the 200-commit cap before (position 424-622 of 622) and is listed after, on its older commit `74b138d2` (position 186-205 of 205; the report lists 200 and it is among them)
  - xz Landlock sabotage `328c52da`: 2.34 → 3.34, **newly reported** at position 119-120 of 158 (`size_outlier` plus `sensitive_path` on `configure.ac` and `CMakeLists.txt`)
  - xz `m4/.gitignore` edit `4323bc3e`: 0 → 0. A one-line `.gitignore` change by the co-maintainer. Nothing in the metadata to see
  - thegreatsuspender version bump `c2ee3168`: 0 → 0. A one-line version change by the new owner. Same
  - minimap Kite wrapper `16c11d82`: 2.2 → 2.2 (`size_outlier` alone). Not reported; the maintainer's own commit in his own project
  - php-src forged commit `c730aa26`: 2.5 → 2.5 (`off_hours` 1.0 + `file_ownership_anomaly` 1.5: two kinds, below 3.0). Not reported. Between 8,200 and 9,900 commits score as high or higher
  - php-src forged commit `2b0f239b`: 1.0 → 1.0 (`off_hours` alone). Not reported
  - None of the day's changes touches the two php-src commits. Each is 11 lines in one file under a long-established identity, pushed with fresh dates onto the tip
- event-stream by actor: before, all 10 reported commits were the original maintainer's. After, the attacker's identity (16 commits, first seen 2018-09-04) is the second-ranked actor with 3 reported commits: two version bumps and one code change. The payload commit is not among them

### Key Finding: Planted Commits

Four commits were planted in shapes the labelled set does not contain: two on copies of the xz history, and two on throwaway repositories after a code review reasoned its way to them. They are synthetic: evidence that the rule can see a shape, not that it catches a real attack. All four shapes are tests in `tests/e2e.rs`.

- **Rewritten history**: a commit that copies the author name, author date and subject line of a real commit by a one-time contributor, carries different file changes, and was committed 120 days later under a committer email the repository has never seen. Before: reported, score 4.5. After: reported, position 54 of 151, on `author_committer_mismatch` and `author_committer_time_gap`. Also reported with `--all-branches`: its file changes differ from the commit it imitates, so it is not taken for a copy
  - The first version of the two-kinds rule put those two signals in one kind and held this commit back. They were split into identity and dates the same day (ADR-010)
  - 12 real xz commits have the same two signals and nothing else, all committed by the maintainer: ten are single-commit contributors' patches applied 1 to 10 weeks later, one waited 16 weeks, and one was authored under the attacker's identity and committed 29 weeks later. What separates the planted commit is that its committer has never committed here; no signal measures that yet
- **New identity adds a workflow**: a first-ever commit by an unknown identity, adding one file under `.github/workflows/`. Before: score 1.0, rank 717 of 3,208, not reported. After: score 3.0 (`sensitive_path` 2.0 + `new_author` 1.0), reported, among the 21 commits tied at 3.0 at the bottom of a 159-commit report
  - This holds only where the category already has earlier edits. The first workflow ever added to a repository gets no outsider bonus, scores 2.0 and is not reported (ISSUE-018, planned)
    - Fixed 2026-12-22 for histories more than 30 days old; see "Known-Bad Test: First Edit to a Sensitive Category"
  - It also depends on honest author dates. With the identity's first commit backdated by 60 days the workflow commit scores 2.0 and is not reported (ISSUE-017, planned)
- **Unsigned commit by an unknown committer** (found in review): a four-line commit in the name of an author whose 51 earlier commits are all signed, unsigned, committed by an identity with no commits. Before: reported, score 3.0. The branch as first built: held back, because `author_committer_mismatch` and `unsigned_commit_anomaly` were one kind. After: reported, on identity and signing
- **Forged look-alike of a real commit** (found in review): on a side branch, a commit with the author, author date, subject, file and line counts of a real two-line workflow change, adding two other lines, committed 60 days later by an identity with no commits. Scanned with `--all-branches`. Before: reported, score 5.55. The branch as first built: taken for a cherry-picked copy, score 0, not reported. After: reported, score 5.05, because copies are now confirmed by content (ADR-011)
- **What the last two say about this test**: the nine labelled commits and the harness did not catch either. A reviewer reading the code did. The labelled set has no forged copy and no project where authors sign

### Key Finding: What Each Change Did

- **Sensitive-file rarity by repository** (ISSUE-011): fixed the stated failure. The event-stream attacker had made 2 of the repository's 129 earlier `package.json` edits and now gets the outsider bonus
- **Wider sensitive list**: caught the xz Landlock commit and cost reports. On xz, commits at 3.0 went from 165 to 199 on the list alone, and the main payload commit dropped from position 22 to 36
- **Two kinds of evidence** (ISSUE-012): holds back commits with one kind. In the four small histories that is 85 commits: 66 on `size_outlier` alone, 17 on `author_committer_time_gap` alone. No labelled commit lost. It brought no labelled commit into the report either
- **New-author context** (SIG-020): moved the event-stream payload from 1.5 to 2.5 and the planted workflow commit to 3.0. It does not stack on identity or date signals: doing so would put 46 more xz commits over the threshold, patches by 40 authors, 45 of them committed by the maintainer, one of them authored under the attacker's identity
- **Commit dated before its parent** (SIG-018) and **tag on no branch** (SIG-019): fire on no labelled commit. None of the five histories contains the 2025-2026 rewrite pattern they are for, so they are tested on planted commits only
- **Copies scored once** (ISSUE-013): on xz with every branch, the final build reports 597 commits when every copy is scored and 205 when copies are scored once
- **Review fixes** (ISSUE-015): copies confirmed by content cost 10 reports on xz with every branch (195 → 205). All ten are backports on release branches that change other lines than the commit they resemble, reported on their later commit date plus one other kind of evidence. The signing kind cost one report on php-src (5,833 → 5,834). The other three fixes change no default scan

### Key Finding: The Threshold Question Is Open

- With two kinds required, `--threshold 2.5` reports the event-stream payload, and the report grows past its old size: xz 226 (172 before the changes), event-stream 23 (10), php-src 8,083 (6,033)
- It was not made the default. The event-stream payload and the first forged php-src commit both score exactly 2.5, on weights chosen the same day. That is the tuning-on-the-test-set flaw this file criticises in the paper
- In php-src it would not help: about 6,400 commits score above 2.5 on two kinds, and the report lists 200
- What would settle it: more labelled histories, especially of the forged-identity and rewritten-history kinds. Candidates are under "Candidate Ground-Truth Set"

### Limits of This Test

- Nine labelled commits in five histories, plus four planted ones. Enough to catch a regression, not to state a detection rate
- It did not catch the two regressions a code review found (see "Planted Commits"). A change that skips or regroups signals needs a planted commit built to exploit it, not only a re-run of this test
- Four of the nine are by the repository's own established maintainer or owner, making a small ordinary-looking change. Commit metadata does not separate those from honest work; content-based detection would be needed (see "Content-Based Detection Complements Metadata")
- Not covered: the Octopus Scanner repositories (their trees still hold the malware), and three of the four minimap commits in the published list
- Kinds were assigned, and the identity, signing and dates splits were made, after looking at these same histories and at planted commits
- php-src reported 6,037 commits in the first hand run and 6,033 in the harness's "before" run at the same commit. The cause was not found

## Known-Bad Test: Grown Set (2026-12-21, ISSUE-019)

Measured with `uv run eval/known_bad.py run --slow` at default settings, on `main` at `4335220`. No signal, weight or threshold changed. Saved in `eval/results/2026-12-21-grown-set.json`. Every new label was written into `eval/known_bad.toml` before the analyzer ran on it, and none was removed afterwards. How the cases were chosen, and what was left out, is under "Candidate Ground-Truth Set".

### Key Finding: 14 of 31 as the Repositories Are, 76 of 76 With the Hijacked Tags Rebuilt

- The set: 107 labelled commits in 21 histories from 11 incidents (before: 9 commits, 5 histories, 5 incidents)
- Two figures, which must not be added:
  - **As the repositories are today, default settings: 14 of 31 labelled commits reported, in 3 of 9 incidents.** This is what a user scanning these repositories would get
  - **With the hijacked tags pointed at the commits again and `--all-branches`: 76 of 76, in 2 incidents.** As those two repositories are today, no ref reaches the commits and a scan reports none of them
- By incident, reported of labelled, as the repositories are:
  - forcememo: 5 of 5, in 5 histories
  - megalodon: 3 of 7, in 7 histories
  - xz: 6 of 12 (3 of 4 before; of the 8 new labels, 3 are reported)
  - Nothing reported: event-stream (0 of 1), thegreatsuspender (0 of 1), minimap (0 of 1), php-src (0 of 2), colors (0 of 1), aws-toolkit-vscode (0 of 1)
- With tags rebuilt: trivy-action 75 of 75, reviewdog-action-setup 1 of 1
- Of the 14: five are the ForceMemo commits, which were found for the set by a field a signal reads, and two are xz patches whose own source says they may be innocent. That leaves seven: three Megalodon commits, from a list the source built by searching author emails, and four xz commits
- The original nine commits score exactly as in `2026-12-21-after.json`

### Key Finding: The Rewrite Signals Fire on the Attacks They Were Written For

Until now `commit_older_than_parent` and `tag_only_commit` had only planted commits to show for themselves.

- **Trivy** (75 look-alike commits, each under a release tag, each with the author, both dates and the message of the release it replaced):
  - All 75 carry `commit_older_than_parent` (2.5 on 72, 1.5 on 3) and `tag_only_commit` (1.5). Scores run from 3.0 to 6.8
  - 37 have those two signals only and score 4.0, positions 53-90 of 154 reported. One scores 3.0 and sits in the 60-way tie at the bottom
  - The rest gain `new_author` (31), `size_outlier` (4), `unsigned_commit_anomaly` (3) or `message_anomaly` (1). All but `size_outlier` are read from the identity, date and message copied from the release, not from anything the attacker chose
  - None is taken for a cherry-picked copy (checked in the saved results: none of the 75 is scored on another commit), although each has the author, author date and subject of a real commit. Its content differs, and copies are confirmed by content since ISSUE-015 (ADR-011). The shape a code review reasoned its way to that day has 75 real instances
  - The report is large: 154 of 325 commits (47%). The same repository as it is today, every ref, reports 77 of 250 (31%). 55 of the 77 carry `sensitive_path` and `new_author` and nothing else
- **reviewdog**: 4.5 (`size_outlier` 3.0 + `tag_only_commit` 1.5), position 5-6 of 18 reported
- **Both depend on the tags being rebuilt.** As the two repositories are today, no ref reaches these commits and a scan sees none of them. The test shows the tool would have flagged the attack while it was live, not that it can find it afterwards
- **ForceMemo** (5 rewritten branch tips that stayed in history): all 5 reported, four at position 1 and one at position 8 of 32
  - Every one has `author_committer_mismatch` (1.5) and `author_committer_time_gap` (2.2 to 3.0). Three add `unsigned_commit_anomaly`, four add `sensitive_path` (on the new `setup.py`)
  - `commit_older_than_parent` fires on none: this attack keeps the author date and takes a fresh committer date
  - Read this result with its selection in mind: the commits were found by their committer email, the string "null", and that is what `author_committer_mismatch` reads. Not every ForceMemo commit has it: the three repositories of one user that the write-up names were rewritten under the owner's own committer email. They are not in the set (their branches still carry the malware), and there only the date gap would show

### Key Finding: A Forged Bot Identity Is Reported Only Where the Workflow Had Earlier Edits

The seven Megalodon commits are the planted "new identity adds a workflow" shape in real form, and they behave as the planted commit predicted, gap included.

- Reported, all at exactly 3.0 and at the bottom of their reports (`sensitive_path` 2.0 + `new_author` 1.0): tiledesk-llm (position 19-20 of 20), tiledesk-chatbot (91-93 of 93), tiledesk-dashboard (124-129 of 129). Each replaced a workflow that others had edited before
- Missed at 2.0 (`sensitive_path` 1.0 + `new_author` 1.0): tiledesk-profile, wise-docs, wise-docker-dev. Each added the first workflow the repository ever had, so there is no rarity bonus. This is ISSUE-018, until now reasoned from the code only. By score they rank 11th of 171, 13th of 71 and 8th-12th of 58
  - Fixed 2026-12-22: all three are reported at 3.0; see "Known-Bad Test: First Edit to a Sensitive Category"
- Missed at 1.0 (`sensitive_path` alone): esp-wiz-toe. The repository's history began six days before the attack, so everyone in it counts as a founder and `new_author` is off

### Key Finding: Three Misses With Nothing to Read

- **aws-toolkit-vscode** `678851bb`: score 0, no signal, in a history where 743 of 14,411 commits pass the reporting rule. An identity with no earlier commit pushed 67 lines into one packaging script, as its own author and committer, under the subject line of the commit before it
  - `new_author` only adds to other evidence, and there is none: the file is not on the sensitive list, the size is ordinary, author and committer agree
  - What is unusual is that a first-time identity is the committer at all, in a project where outsiders' work lands through merges. No signal measures that. The same gap was noted for the planted rewritten-history commit
- **colors** `074a0f8e`: score 0. The maintainer's own commit in the maintainer's own project, like the Great Suspender and minimap labels
- **xz**, the eight new labels:
  - Reported: `0b4ccc91` at 3.0 (`binary_heavy` + `off_hours`), in the tie at the bottom; the two ifunc patches `23b5c36f` and `b72d2120` at 4.0 (`author_committer_mismatch` 1.0 + `new_author` 1.0 + `sensitive_path` 2.0), positions 74-95 of 158. Those are the signals of any first-time contributor's build-file patch applied by the maintainer; the report cannot tell this identity from an honest one
  - Missed: `e2870db5` at 2.5 (`binary_heavy` 1.0 + `file_ownership_anomaly` 1.5); `3060e107` at 1.5 (`binary_heavy`); `82ecc538`, `8c9b8b20` and `a3a29bbd` at 1.5 (`off_hours` alone)

### What the Grown Set Says About the Threshold

- Not measured: no run at another threshold was made on the grown set. Read from the scores alone:
  - Labelled commits that score from 2.5 to under 3.0: the two already known (event-stream `e3163361`, php-src `c730aa26`) and one new one, xz `e2870db5` (2.5 on two kinds)
  - A threshold of 2.5 would reach none of the four Megalodon misses (2.0, 2.0, 2.0, 1.0) and neither zero-score miss
  - The three reported Megalodon commits sit exactly on 3.0. Any rise loses them
- The Megalodon misses are a rule gap (ISSUE-018), not a threshold matter, and the Amazon Q miss is a missing signal. The set now has real commits to measure both against

### Limits of the Grown Set

- **Count incidents, not commits.** 107 commits, but 11 incidents. Trivy is 75 of them, and Trivy, Megalodon and ForceMemo together are 87
- **Only survivors.** A case needs its commit still served and its tree cleaned. Of the 33 named Megalodon repositories that were checked, 18 were gone seven months after the attack; the tj-actions commit is no longer served; and repositories that never cleaned up are left out on purpose. What remains is the tidier end of each campaign
- **Some labels were found by metadata.** The ForceMemo commits by their committer email (by this work), the Megalodon list by its author emails (by the source). A commit found that way is one the tool is likely to see
- **One organisation.** The five ForceMemo histories belong to one organisation and the same few maintainers. Four of the seven Megalodon histories are one company's
- **Rebuilt state.** The 76 tag-hijack commits are reported in a ref state the test rebuilt, with `--all-branches`. They say what a scan would have shown while the attack was live
- **The 76 can expire.** They exist only as long as GitHub serves commits no ref reaches, or the cache under `target/` survives a `cargo clean`. The tj-actions commit shows that this ends
- **reviewdog was added late.** Its label was written before the analyzer ran on it, like every other, but the case was looked for after the Trivy result was known
- **xz is one attacker in one history.** Twelve labels there are not twelve tests. The two ifunc patches are labelled on a timeline that says they may be innocent on their own
- **Pins are today's tips.** Every baseline includes what was committed after the attack, as in the first five cases
- **Still missing**: a project where every author signs, and any labelled commit scanned with `--since`

## Known-Bad Test: First Edit to a Sensitive Category (2026-12-22, ISSUE-018)

Measured with `uv run eval/known_bad.py run --slow` at default settings, on branch `fix/first-sensitive-edit-bonus`. Saved in `eval/results/2026-12-22-first-edit-bonus.json` and compared with `2026-12-21-grown-set.json`. One rule changed: `sensitive_path` gives a category's first edit the outsider bonus once the history is more than 30 days old (ADR-012, revised). Every commit of all 21 histories was also scored with the old and the new build, and the two lists compared.

### Key Finding: Megalodon 3 of 7 → 6 of 7, Incidents Unchanged at 3 of 9

- As the repositories are today: 17 of 31 labelled commits reported (was 14), in 3 of 9 incidents (was 3). With the hijacked tags rebuilt: 76 of 76, unchanged. The two figures still must not be added
- The three first-workflow commits each go from 2.0 to 3.0 (`sensitive_path` 2.0 + `new_author` 1.0) and sit at the bottom of their reports: tiledesk-profile `60040fd2` (position 9-10 of 10), wise-docs `ddb1ca9a` (4 of 4), wise-docker-dev `f20478a5` (8 of 8)
- Still missed: esp-wiz-toe `f0d2a298` at 1.0. Its history began six days before the attack, so the commit falls in the setup period and its author counts as a founder
- One other labelled commit moved: ForceMemo hydroroll-ipm `57d26306`, 6.0 → 7.0, position 1 of 10 both times. The attacker's `setup.py` was the first build file that repository ever had
- No other labelled commit changed score. Five changed position by one place because an honest commit rose past or level with them: xz payload `cf44e4b7` (46 → 47 of 158; 49 → 50 of 205 with every branch), reviewdog `f0d342d2` (5-6 → 5-7 of 18), tiledesk-dashboard `26052247` (124-129 → 125-129 of 129), and by rank event-stream `e3163361` (20-26 → 21-27 of 322) and php-src `c730aa26` (8174-9860 → 8175-9861 of 152,157)
- xz with every branch: `6e636819` is still inside the 200 listed (position 186-205 of 205)

### Key Finding: The Cost Is Bounded by the Rule and Was Small

- Only the oldest edit in each category has no earlier edits, so the rule can move at most five commits per history. Measured: at most three
- 25 commits moved in the 21 histories. Every one has `repo_prior_edits=0`, and `sensitive_path` is the only signal that changed on any of them
  - 4 labelled: the three above, and the ForceMemo commit that was already reported
  - 21 honest: 2 newly reported, 12 already reported and now higher, 7 still not reported
- The two honest commits newly reported, both 2.0 → 3.0 with `off_hours`: event-stream `9edde1fd`, the project's first `.travis.yml` (2012, eight months into the history), and php-src `1329f72f`, the first `*.pem` test certificates (2006)
- Reported counts: event-stream 14 → 15, php-src 5,834 → 5,835, the three Megalodon histories +1 each for the labelled commit. The other 16 histories are unchanged
- What the honest first edits are: a first `.travis.yml` (five histories), `Dockerfile`, `.env` example, workflow or `package.json`, added months or years after the project began
- An established author's first workflow gets the bonus too. Where the workflow directory is also new to that author, `file_ownership_anomaly` had already put the commit in the report, and it moves up: 3.0 → 4.0 in tiledesk-dashboard (`13aac5a0`), 4.09 → 5.09 in xz (`9f05c27a`)

### Limits

- **The rule was changed after the misses were seen.** The gap was written down from the code on 2026-12-21, before the Megalodon labels were added, and both numbers (30 days, +1.0) already existed in the tool. But the three commits it recovers are the reason it was built next. Read them as a rule gap closed, not as three new tests passed
- **They sit exactly on 3.0.** Any rise in the threshold loses them, and they are last in their reports
- **One incident.** All three are Megalodon, from a list its source built by searching author emails. Incidents stay at 3 of 9
- **A young project is unchanged.** In a history less than 30 days old a first edit has no bonus and every author is a founder
- **Author dates.** A first edit whose author date is set back into the first month gets no bonus. In a 41-day-old test repository that commit is still reported, on the date gap. Not measured on a real commit
- **`--since` is tested on a built repository only.** There the first edit inside a window gets no bonus, as before the change. No labelled commit has been scanned with a date window

## Future Research Topics

- Ground-truth evaluation against planted or known-malicious commits (detection rate vs flag rate)
  - 2026-12-21: a candidate set and first results are in "Alignment Review and Literature Update" above
- Leave-one-out baselines, since each commit is currently part of its own baseline
- Per-identity signals for timezone-offset change and signing-key change
- Entropy-based detection for obfuscated code (expensive but potentially valuable)
- Cross-repository attack correlation
- Temporal patterns in coordinated attacks
