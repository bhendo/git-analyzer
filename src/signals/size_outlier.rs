//! Size outlier detection for commits with unusually large changes.

use crate::baseline::{ActorBaseline, Welford};
use crate::report::Signal;

use super::{CommitContext, SignalDetector};

pub const MIN_SIZE_ZSCORE: f64 = 2.0;

/// Detects commits where size metrics (additions, deletions, files_changed)
/// are statistical outliers for the actor.
pub struct SizeOutlierDetector;

impl SignalDetector for SizeOutlierDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        let mut signals = Vec::new();

        if let Some(signal) = check_size_outlier(
            &baseline.size.additions,
            ctx.non_ignored.additions as f64,
            "additions",
        ) {
            signals.push(signal);
        }

        if let Some(signal) = check_size_outlier(
            &baseline.size.deletions,
            ctx.non_ignored.deletions as f64,
            "deletions",
        ) {
            signals.push(signal);
        }

        if let Some(signal) = check_size_outlier(
            &baseline.size.files_changed,
            ctx.non_ignored.files_changed as f64,
            "files_changed",
        ) {
            signals.push(signal);
        }

        signals
    }
}

pub(crate) fn check_size_outlier(stats: &Welford, value: f64, label: &str) -> Option<Signal> {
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
        weight: zscore.min(3.0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aliases::AliasMap;
    use crate::allowlist::CIAllowlist;
    use crate::baseline::BaselineStats;
    use crate::sensitive_paths::SensitivePathConfig;
    use crate::signals::test_helpers::*;

    #[test]
    fn size_outlier_detects_large_commits() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(1000, 50, 5, 14); // 1000 additions is way above mean of 100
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

        let detector = SizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(!signals.is_empty());
        let signal = signals
            .iter()
            .find(|s| s.value.contains("additions"))
            .unwrap();
        assert_eq!(signal.signal_type, "size_outlier");
        assert!(signal.value.contains("additions=1000"));
    }

    #[test]
    fn size_outlier_weight_capped() {
        // Create baseline with very low stddev to produce high z-score
        let mut baseline = ActorBaseline::default();
        // All samples at exactly 100, producing near-zero stddev
        for _ in 0..30 {
            baseline.size.additions.update(100.0);
            baseline.size.deletions.update(50.0);
            baseline.size.files_changed.update(5.0);
            baseline.hourly_histogram[14] += 1;
        }
        // Add tiny variance so stddev is non-zero but very small
        baseline.size.additions.update(101.0);

        // Commit with 10000 additions - extreme outlier that would produce z > 3.0
        let commit = make_commit(10000, 50, 5, 14);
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

        let detector = SizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(!signals.is_empty());
        let signal = signals
            .iter()
            .find(|s| s.value.contains("additions"))
            .unwrap();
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
