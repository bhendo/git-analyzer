//! First-time large change detection for new contributors.

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{CommitContext, SignalDetector};

pub const MIN_FIRST_COMMIT_ZSCORE: f64 = 2.0;

/// Detects unusually large changes made within an actor's first N commits.
pub struct FirstTimeLargeChangeDetector;

impl SignalDetector for FirstTimeLargeChangeDetector {
    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        if ctx.first_commit_window == 0 {
            return vec![];
        }
        if ctx.actor_commits_remaining == 0 {
            return vec![];
        }
        if ctx.actor_commits_remaining > ctx.first_commit_window as u64 {
            return vec![];
        }

        let total_changes = (ctx.non_ignored.additions + ctx.non_ignored.deletions) as f64;
        if total_changes == 0.0 {
            return vec![];
        }

        let stats = ctx.all_baselines.first_commit_changes();
        let stddev = stats.stddev().unwrap_or(0.0);
        if stddev <= 0.0 {
            return vec![];
        }
        let mean = stats.mean();
        if total_changes <= mean {
            return vec![];
        }
        let zscore = (total_changes - mean) / stddev;
        if zscore < MIN_FIRST_COMMIT_ZSCORE {
            return vec![];
        }

        vec![Signal {
            signal_type: "first_time_large_change".to_string(),
            value: format!("total_changes={total_changes:.0} z={zscore:.2}"),
            weight: zscore.min(3.0),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aliases::AliasMap;
    use crate::allowlist::CIAllowlist;
    use crate::baseline::BaselineStats;
    use crate::git_log::GitFileStat;
    use crate::sensitive_paths::SensitivePathConfig;
    use crate::signals::non_ignored_size_stats;
    use crate::signals::test_helpers::*;
    use crate::signals::CommitContext;

    #[test]
    fn first_time_large_change_detects_outlier() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(2000, 500, 5, 14);
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        for value in [10u64, 12, 14, 16, 18, 20] {
            all_baselines.update_first_commit_changes(value);
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 2,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "first_time_large_change");
        assert!(signal.value.contains("total_changes=2500"));
    }

    #[test]
    fn first_time_large_change_ignores_non_first_commits() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(2000, 500, 5, 14);
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        for value in [10u64, 12, 14, 16, 18, 20] {
            all_baselines.update_first_commit_changes(value);
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 10,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn first_time_large_change_ignores_package_manager_only_changes() {
        let baseline = make_baseline_with_commits(30, 14);
        let mut commit = make_commit(2000, 500, 2, 14);
        commit.files = vec![
            GitFileStat {
                additions: Some(10),
                deletions: Some(2),
                path: "package-lock.json".to_string(),
            },
            GitFileStat {
                additions: Some(3),
                deletions: Some(1),
                path: "Cargo.lock".to_string(),
            },
        ];
        commit.additions = 13;
        commit.deletions = 3;
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        for value in [10u64, 12, 14, 16, 18, 20] {
            all_baselines.update_first_commit_changes(value);
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 1,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn first_time_large_change_allows_non_ignored_files() {
        let baseline = make_baseline_with_commits(30, 14);
        let mut commit = make_commit(2000, 500, 2, 14);
        commit.files = vec![
            GitFileStat {
                additions: Some(10),
                deletions: Some(2),
                path: "package-lock.json".to_string(),
            },
            GitFileStat {
                additions: Some(300),
                deletions: Some(100),
                path: "src/lib.rs".to_string(),
            },
        ];
        commit.additions = 310;
        commit.deletions = 102;
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        for value in [10u64, 12, 14, 16, 18, 20] {
            all_baselines.update_first_commit_changes(value);
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 1,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
    }

    #[test]
    fn first_time_large_change_weight_capped() {
        // Create baseline with very low stddev to produce high z-score
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(50000, 10000, 5, 14); // Extremely large commit
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        // Create first commit stats with very tight distribution
        for _ in 0..30 {
            all_baselines.update_first_commit_changes(15);
        }
        // Add tiny variance so stddev is non-zero but very small
        all_baselines.update_first_commit_changes(16);

        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 2,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        // z-score should be very high (displayed in value), but weight should be capped at 3.0
        assert!(
            signal.weight <= 3.0,
            "Weight should be capped at 3.0, got {}",
            signal.weight
        );
        assert!(
            (signal.weight - 3.0).abs() < 0.01,
            "Weight should be exactly 3.0 for extreme outliers"
        );
    }
}
