use crate::aliases::AliasMap;
use crate::allowlist::CIAllowlist;
use crate::baseline::{ActorBaseline, BaselineStats, Welford, parse_hour};
use crate::git_log::GitCommit;
use crate::report::Signal;

pub const MIN_SIZE_ZSCORE: f64 = 2.0;
pub const OFF_HOURS_RATIO: f64 = 0.05;
pub const MIN_COMMITS_FOR_HOUR_SIGNAL: u64 = 20;

/// Context provided to signal detectors for each commit.
pub struct CommitContext<'a> {
    pub commit: &'a GitCommit,
    pub actor_key: &'a str,
    pub aliases: &'a AliasMap,
    pub all_baselines: &'a BaselineStats,
    pub ci_allowlist: &'a CIAllowlist,
}

/// Trait for implementing anomaly signal detectors.
pub trait SignalDetector {
    fn name(&self) -> &'static str;
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal>;
}

/// Detects commits where size metrics (additions, deletions, files_changed)
/// are statistical outliers for the actor.
pub struct SizeOutlierDetector;

impl SignalDetector for SizeOutlierDetector {
    fn name(&self) -> &'static str {
        "size_outlier"
    }

    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        let mut signals = Vec::new();

        if let Some(signal) = check_size_outlier(
            &baseline.size.additions,
            ctx.commit.additions as f64,
            "additions",
        ) {
            signals.push(signal);
        }

        if let Some(signal) = check_size_outlier(
            &baseline.size.deletions,
            ctx.commit.deletions as f64,
            "deletions",
        ) {
            signals.push(signal);
        }

        if let Some(signal) = check_size_outlier(
            &baseline.size.files_changed,
            ctx.commit.files.len() as f64,
            "files_changed",
        ) {
            signals.push(signal);
        }

        signals
    }
}

fn check_size_outlier(stats: &Welford, value: f64, label: &str) -> Option<Signal> {
    let stddev = stats.stddev().unwrap_or(0.0);
    if stddev <= 0.0 {
        return None;
    }
    let mean = stats.mean();
    if value <= mean {
        return None;
    }
    let zscore = (value - mean) / stddev;
    if zscore < MIN_SIZE_ZSCORE {
        return None;
    }
    Some(Signal {
        signal_type: "size_outlier".to_string(),
        value: format!("{label}={value:.0} z={zscore:.2}"),
        weight: zscore,
    })
}

/// Detects commits made during unusual hours for the actor.
pub struct OffHoursDetector;

impl SignalDetector for OffHoursDetector {
    fn name(&self) -> &'static str {
        "off_hours"
    }

    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        let hour = match parse_hour(&ctx.commit.author_time) {
            Some(h) => h,
            None => return vec![],
        };
        let total = baseline.total_commits();
        if total < MIN_COMMITS_FOR_HOUR_SIGNAL {
            return vec![];
        }
        let count = baseline.hourly_histogram[hour];
        let ratio = count as f64 / total as f64;
        if ratio > OFF_HOURS_RATIO {
            return vec![];
        }
        let weight = if ratio <= 0.02 { 1.5 } else { 1.0 };
        vec![Signal {
            signal_type: "off_hours".to_string(),
            value: format!("utc_hour={hour} ratio={ratio:.3}"),
            weight,
        }]
    }
}

/// Detects commits where author and committer identities differ
/// after alias normalization, excluding known CI/bot accounts.
pub struct AuthorCommitterMismatchDetector;

impl SignalDetector for AuthorCommitterMismatchDetector {
    fn name(&self) -> &'static str {
        "author_committer_mismatch"
    }

    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        // Normalize author and committer emails via aliases
        let author_email = ctx.aliases.canonical_email(&ctx.commit.author.email);
        let committer_email = ctx.aliases.canonical_email(&ctx.commit.committer.email);

        // No mismatch if emails match after normalization
        if author_email.eq_ignore_ascii_case(committer_email) {
            return vec![];
        }

        // Skip if committer is a known CI/bot account
        if ctx.ci_allowlist.is_ci_bot(committer_email) {
            return vec![];
        }

        // Calculate weight based on author/committer commit counts
        let author_commits = ctx
            .all_baselines
            .actor(author_email)
            .map(|b| b.total_commits())
            .unwrap_or(0);
        let committer_commits = ctx
            .all_baselines
            .actor(committer_email)
            .map(|b| b.total_commits())
            .unwrap_or(0);

        // Base weight: 1.0
        // +1.0 if author has ≤1 commits (potential impersonation target)
        // +0.5 if committer has 0 commits (unknown committer)
        let mut weight = 1.0;
        if author_commits <= 1 {
            weight += 1.0;
        }
        if committer_commits == 0 {
            weight += 0.5;
        }

        vec![Signal {
            signal_type: "author_committer_mismatch".to_string(),
            value: format!(
                "author={} committer={} author_commits={} committer_commits={}",
                author_email, committer_email, author_commits, committer_commits
            ),
            weight,
        }]
    }
}

/// Returns the default set of signal detectors.
pub fn default_detectors() -> Vec<Box<dyn SignalDetector>> {
    vec![
        Box::new(SizeOutlierDetector),
        Box::new(OffHoursDetector),
        Box::new(AuthorCommitterMismatchDetector),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_log::{GitPerson, GitFileStat};

    fn make_baseline_with_commits(n: u64, hour: usize) -> ActorBaseline {
        let mut baseline = ActorBaseline::default();
        // Add variance to the data so stddev is non-zero
        for i in 0..n {
            let noise = (i as f64) * 2.0;
            baseline.size.additions.update(100.0 + noise);
            baseline.size.deletions.update(50.0 + noise);
            baseline.size.files_changed.update(5.0 + (i as f64) * 0.1);
            baseline.hourly_histogram[hour] += 1;
        }
        baseline
    }

    fn make_commit(additions: u64, deletions: u64, files: usize, hour: usize) -> GitCommit {
        make_commit_with_emails(
            additions,
            deletions,
            files,
            hour,
            "test@example.com",
            "test@example.com",
        )
    }

    fn make_commit_with_emails(
        additions: u64,
        deletions: u64,
        files: usize,
        hour: usize,
        author_email: &str,
        committer_email: &str,
    ) -> GitCommit {
        GitCommit {
            sha: "abc123".to_string(),
            author: GitPerson { name: "Author".to_string(), email: author_email.to_string() },
            committer: GitPerson { name: "Committer".to_string(), email: committer_email.to_string() },
            author_time: format!("2024-01-01T{:02}:00:00Z", hour),
            committer_time: format!("2024-01-01T{:02}:00:00Z", hour),
            parents: vec![],
            message: "test commit".to_string(),
            files: (0..files).map(|i| GitFileStat {
                additions: Some(1),
                deletions: Some(1),
                path: format!("file{}.rs", i),
            }).collect(),
            additions,
            deletions,
        }
    }

    fn make_test_context<'a>(
        commit: &'a GitCommit,
        aliases: &'a AliasMap,
        all_baselines: &'a BaselineStats,
        ci_allowlist: &'a CIAllowlist,
    ) -> CommitContext<'a> {
        CommitContext {
            commit,
            actor_key: "test",
            aliases,
            all_baselines,
            ci_allowlist,
        }
    }

    #[test]
    fn size_outlier_detects_large_commits() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(1000, 50, 5, 14); // 1000 additions is way above mean of 100
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist);

        let detector = SizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(!signals.is_empty());
        let signal = signals.iter().find(|s| s.value.contains("additions")).unwrap();
        assert_eq!(signal.signal_type, "size_outlier");
        assert!(signal.value.contains("additions=1000"));
    }

    #[test]
    fn off_hours_detects_unusual_time() {
        let baseline = make_baseline_with_commits(30, 14); // all commits at 14:00
        let commit = make_commit(100, 50, 5, 3); // commit at 3:00 AM
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist);

        let detector = OffHoursDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "off_hours");
        assert!(signal.value.contains("utc_hour=3"));
    }

    #[test]
    fn off_hours_ignores_normal_time() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(100, 50, 5, 14); // commit at usual time
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist);

        let detector = OffHoursDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn author_committer_mismatch_basic_detection() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "bob@example.com");
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        // Bob has many commits
        for _ in 0..50 {
            all_baselines.update("bob@example.com", 100, 50, 5, "2024-01-01T14:00:00Z");
        }
        let ci_allowlist = CIAllowlist::default();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist);

        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "author_committer_mismatch");
        assert!(signal.value.contains("author=alice@example.com"));
        assert!(signal.value.contains("committer=bob@example.com"));
    }

    #[test]
    fn author_committer_mismatch_no_signal_when_same() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "alice@example.com");
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist);

        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn author_committer_mismatch_ci_bot_filtered() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_emails(
            100, 50, 5, 14,
            "alice@example.com",
            "github-actions[bot]@users.noreply.github.com",
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::with_defaults();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist);

        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "CI bot committer should be filtered");
    }

    #[test]
    fn author_committer_mismatch_weight_tiers() {
        let baseline = make_baseline_with_commits(30, 14);
        let aliases = AliasMap::default();
        let ci_allowlist = CIAllowlist::default();

        // Case 1: Established author (>1 commits), established committer (>0 commits)
        // Base weight only: 1.0
        let mut all_baselines = BaselineStats::default();
        for _ in 0..10 {
            all_baselines.update("alice@example.com", 100, 50, 5, "2024-01-01T14:00:00Z");
            all_baselines.update("bob@example.com", 100, 50, 5, "2024-01-01T14:00:00Z");
        }
        let commit = make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "bob@example.com");
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist);
        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 1.0).abs() < 0.01, "Established author/committer should have base weight 1.0");

        // Case 2: New author (≤1 commits), established committer
        // Base + 1.0 = 2.0
        let mut all_baselines = BaselineStats::default();
        all_baselines.update("alice@example.com", 100, 50, 5, "2024-01-01T14:00:00Z"); // 1 commit
        for _ in 0..10 {
            all_baselines.update("bob@example.com", 100, 50, 5, "2024-01-01T14:00:00Z");
        }
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 2.0).abs() < 0.01, "New author should add +1.0 weight");

        // Case 3: New author, unknown committer (0 commits)
        // Base + 1.0 + 0.5 = 2.5
        let mut all_baselines = BaselineStats::default();
        all_baselines.update("alice@example.com", 100, 50, 5, "2024-01-01T14:00:00Z"); // 1 commit
        // bob has 0 commits
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 2.5).abs() < 0.01, "New author + unknown committer should have weight 2.5");
    }
}
