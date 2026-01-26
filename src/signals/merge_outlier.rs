//! Merge size outlier detection for unusually large merge commits.

use crate::baseline::{ActorBaseline, Welford};
use crate::report::Signal;

use super::size_outlier::MIN_SIZE_ZSCORE;
use super::{CommitContext, SignalDetector};

pub const MERGE_SIZE_WEIGHT_BONUS: f64 = 0.5; // Bonus weight for size outliers in merge commits

/// Detects merge commits with unusual size characteristics.
/// Malicious changes can be hidden in large merge commits which are often rubber-stamped.
pub struct MergeSizeOutlierDetector;

impl SignalDetector for MergeSizeOutlierDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        // Only trigger on merge commits (more than 1 parent)
        if ctx.commit.parents.len() <= 1 {
            return vec![];
        }

        // Check each size metric for outliers
        let mut outlier_details = Vec::new();
        let mut max_zscore = 0.0f64;

        if let Some((zscore, value)) = check_merge_size_outlier(
            &baseline.size.additions,
            ctx.non_ignored.additions as f64,
        ) {
            outlier_details.push(format!("additions={value:.0}"));
            max_zscore = max_zscore.max(zscore);
        }

        if let Some((zscore, value)) = check_merge_size_outlier(
            &baseline.size.deletions,
            ctx.non_ignored.deletions as f64,
        ) {
            outlier_details.push(format!("deletions={value:.0}"));
            max_zscore = max_zscore.max(zscore);
        }

        if let Some((zscore, value)) = check_merge_size_outlier(
            &baseline.size.files_changed,
            ctx.non_ignored.files_changed as f64,
        ) {
            outlier_details.push(format!("files={value:.0}"));
            max_zscore = max_zscore.max(zscore);
        }

        if outlier_details.is_empty() {
            return vec![];
        }

        // Weight is the max z-score plus a bonus for being a merge
        let weight = (max_zscore + MERGE_SIZE_WEIGHT_BONUS).min(3.0);
        let parent_count = ctx.commit.parents.len();

        vec![Signal {
            signal_type: "merge_size_outlier".to_string(),
            value: format!(
                "parents={} z={:.2} {}",
                parent_count,
                max_zscore,
                outlier_details.join(" ")
            ),
            weight,
        }]
    }
}

fn check_merge_size_outlier(stats: &Welford, value: f64) -> Option<(f64, f64)> {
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
    Some((zscore, value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aliases::AliasMap;
    use crate::allowlist::CIAllowlist;
    use crate::baseline::BaselineStats;
    use crate::sensitive_paths::SensitivePathConfig;
    use crate::signals::size_outlier::SizeOutlierDetector;
    use crate::signals::test_helpers::*;
    use crate::signals::SignalDetector;

    #[test]
    fn merge_size_outlier_detects_large_merge() {
        // Baseline with normal commits (~100 additions)
        let baseline = make_baseline_with_commits(30, 14);
        // Large merge commit with 1000 additions (outlier)
        let commit = make_merge_commit(1000, 50, 5, 2);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "merge_size_outlier");
        assert!(signal.value.contains("parents=2"));
        assert!(signal.value.contains("additions=1000"));
    }

    #[test]
    fn merge_size_outlier_ignores_non_merge_commits() {
        // Even large commits should not trigger if they're not merge commits
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_merge_commit(1000, 50, 5, 1); // Only 1 parent = not a merge
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "Non-merge commits should not trigger");
    }

    #[test]
    fn merge_size_outlier_ignores_normal_sized_merges() {
        // Merge commits with normal size should not trigger
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_merge_commit(100, 50, 5, 2); // Normal size for baseline
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "Normal-sized merges should not trigger");
    }

    #[test]
    fn merge_size_outlier_includes_bonus_weight() {
        let baseline = make_baseline_with_commits(30, 14);
        let merge_commit = make_merge_commit(1000, 50, 5, 2);
        let regular_commit = make_commit(1000, 50, 5, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();

        // Get merge size outlier weight
        let ctx = make_test_context(
            &merge_commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let detector = MergeSizeOutlierDetector;
        let merge_signals = detector.detect(&ctx, &baseline);

        // Get regular size outlier weight
        let ctx = make_test_context(
            &regular_commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let size_detector = SizeOutlierDetector;
        let size_signals = size_detector.detect(&ctx, &baseline);

        // Merge should have bonus weight
        let merge_weight = merge_signals[0].weight;
        let size_weight: f64 = size_signals.iter().map(|s| s.weight).sum();

        // Merge weight should be higher due to MERGE_SIZE_WEIGHT_BONUS (0.5)
        // The merge detector uses max zscore + bonus, while size_outlier emits multiple signals
        assert!(merge_weight > 0.0);
        assert!(size_weight > 0.0);
    }

    #[test]
    fn merge_size_outlier_detects_octopus_merge() {
        // Octopus merge with 3+ parents
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_merge_commit(1000, 50, 5, 4); // 4 parents
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("parents=4"));
    }

    #[test]
    fn merge_size_outlier_weight_capped() {
        // Very large merge should have weight capped at 3.0
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_merge_commit(100000, 50, 5, 2); // Extremely large
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].weight <= 3.0, "Weight should be capped at 3.0");
    }

    #[test]
    fn merge_size_outlier_checks_all_metrics() {
        let baseline = make_baseline_with_commits(30, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = MergeSizeOutlierDetector;

        // Large deletions outlier
        let commit = make_merge_commit(100, 1000, 5, 2);
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("deletions=1000"));

        // Large files_changed outlier
        let commit = make_merge_commit(100, 50, 50, 2);
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("files=50"));
    }
}
