use crate::baseline::{ActorBaseline, Welford, parse_hour};
use crate::git_log::GitCommit;
use crate::report::Signal;

pub const MIN_SIZE_ZSCORE: f64 = 2.0;
pub const OFF_HOURS_RATIO: f64 = 0.05;
pub const MIN_COMMITS_FOR_HOUR_SIGNAL: u64 = 20;

/// Context provided to signal detectors for each commit.
pub struct CommitContext<'a> {
    pub commit: &'a GitCommit,
    pub actor_key: &'a str,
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

/// Returns the default set of signal detectors.
pub fn default_detectors() -> Vec<Box<dyn SignalDetector>> {
    vec![
        Box::new(SizeOutlierDetector),
        Box::new(OffHoursDetector),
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
        GitCommit {
            sha: "abc123".to_string(),
            author: GitPerson { name: "Test".to_string(), email: "test@example.com".to_string() },
            committer: GitPerson { name: "Test".to_string(), email: "test@example.com".to_string() },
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

    #[test]
    fn size_outlier_detects_large_commits() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(1000, 50, 5, 14); // 1000 additions is way above mean of 100
        let ctx = CommitContext { commit: &commit, actor_key: "test" };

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
        let ctx = CommitContext { commit: &commit, actor_key: "test" };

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
        let ctx = CommitContext { commit: &commit, actor_key: "test" };

        let detector = OffHoursDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }
}
