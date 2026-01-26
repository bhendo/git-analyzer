//! Size outlier detection for commits with unusually large changes.

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{CommitContext, SignalDetector, SizeMetrics};

pub const MIN_SIZE_ZSCORE: f64 = 2.0;

/// Detects commits where size metrics (additions, deletions, files_changed)
/// are statistical outliers for the actor.
pub struct SizeOutlierDetector;

impl SignalDetector for SizeOutlierDetector {
    fn name(&self) -> &'static str {
        "size_outlier"
    }

    fn description(&self) -> &'static str {
        "Detect commits where size metrics are statistical outliers"
    }

    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        let metrics = SizeMetrics::from_non_ignored(&ctx.non_ignored);
        metrics
            .all_outliers(&baseline.size, MIN_SIZE_ZSCORE)
            .into_iter()
            .map(|(label, value, zscore)| Signal {
                signal_type: "size_outlier".to_string(),
                value: format!("{label}={value:.0} z={zscore:.2}"),
                weight: zscore.min(3.0),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_helpers::{make_baseline_with_commits, make_commit, TestFixture};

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
}
