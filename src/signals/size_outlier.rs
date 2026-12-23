//! Size outlier detection for commits with unusually large changes.

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{CommitContext, SignalDetector, SignalKind, SizeMetrics};

pub const MIN_SIZE_ZSCORE: f64 = 2.0;

/// Detects commits where size metrics (additions, deletions, files_changed)
/// are statistical outliers for the actor.
///
/// Emits at most one signal per commit, weighted by the largest z-score, so a
/// commit that is big on all three metrics does not count three times
/// (ADR-008). Merge commits are left to `merge_size_outlier`.
pub struct SizeOutlierDetector;

impl SignalDetector for SizeOutlierDetector {
    fn name(&self) -> &'static str {
        "size_outlier"
    }

    fn description(&self) -> &'static str {
        "Detect commits where size metrics are statistical outliers"
    }

    fn kind(&self) -> SignalKind {
        SignalKind::Size
    }

    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        if ctx.commit.parents.len() > 1 {
            return vec![];
        }

        let metrics = SizeMetrics::from_non_ignored(&ctx.non_ignored);
        let outliers = metrics.all_outliers(&baseline.size, MIN_SIZE_ZSCORE);
        if outliers.is_empty() {
            return vec![];
        }

        let max_zscore = outliers.iter().map(|(_, _, z)| *z).fold(0.0, f64::max);
        let details: Vec<String> = outliers
            .iter()
            .map(|(label, value, zscore)| format!("{label}={value:.0} z={zscore:.2}"))
            .collect();

        vec![Signal {
            signal_type: "size_outlier".to_string(),
            value: details.join(", "),
            weight: max_zscore.min(3.0),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_helpers::{
        TestFixture, make_baseline_with_commits, make_commit, make_merge_commit,
    };

    #[test]
    fn size_outlier_detects_large_commits() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(1000, 50, 5, 14); // 1000 additions is way above mean of 100
        let fixture = TestFixture::new();
        let ctx = fixture.context(&commit);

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
        let fixture = TestFixture::new();
        let ctx = fixture.context(&commit);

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

    #[test]
    fn size_outlier_emits_one_signal_for_several_metrics() {
        let baseline = make_baseline_with_commits(30, 14);
        // Far above the baseline on additions, deletions and files changed.
        let commit = make_commit(5000, 4000, 400, 14);
        let fixture = TestFixture::new();
        let ctx = fixture.context(&commit);

        let signals = SizeOutlierDetector.detect(&ctx, &baseline);

        assert_eq!(
            signals.len(),
            1,
            "one signal per commit, not one per metric"
        );
        let signal = &signals[0];
        assert!(signal.value.contains("additions=5000"));
        assert!(signal.value.contains("deletions=4000"));
        assert!(signal.value.contains("files_changed=400"));
        assert!((signal.weight - 3.0).abs() < 0.01);
    }

    #[test]
    fn size_outlier_leaves_merges_to_merge_detector() {
        let baseline = make_baseline_with_commits(30, 14);
        let merge = make_merge_commit(5000, 50, 5, 2);
        let fixture = TestFixture::new();
        let ctx = fixture.context(&merge);

        assert!(SizeOutlierDetector.detect(&ctx, &baseline).is_empty());
    }
}
