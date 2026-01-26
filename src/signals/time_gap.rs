//! Author-committer time gap detection for suspicious timestamp patterns.

use crate::baseline::{parse_timestamp, ActorBaseline};
use crate::report::Signal;

use super::{CommitContext, SignalDetector};

pub const TIME_GAP_THRESHOLD_SECS: i64 = 604_800; // 7 days in seconds

/// Detects commits where the gap between author_time and committer_time
/// exceeds 7 days, which can indicate rebased malicious commits or timestamp manipulation.
pub struct AuthorCommitterTimeGapDetector;

impl SignalDetector for AuthorCommitterTimeGapDetector {
    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        let author_ts = match parse_timestamp(&ctx.commit.author_time) {
            Some(ts) => ts,
            None => return vec![],
        };
        let committer_ts = match parse_timestamp(&ctx.commit.committer_time) {
            Some(ts) => ts,
            None => return vec![],
        };

        let gap_secs = (committer_ts - author_ts).abs();
        if gap_secs < TIME_GAP_THRESHOLD_SECS {
            return vec![];
        }

        let gap_days = gap_secs as f64 / 86400.0;
        // Weight formula: 1.0 + 0.5 * log2(gap_days / 7), capped at 3.0
        let weight = (1.0 + 0.5 * (gap_days / 7.0).log2()).min(3.0);

        vec![Signal {
            signal_type: "author_committer_time_gap".to_string(),
            value: format!("gap_days={:.1}", gap_days),
            weight,
        }]
    }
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
    fn time_gap_detects_large_gap() {
        // 30-day gap should trigger signal
        let baseline = make_baseline_with_commits(10, 14);
        let commit =
            make_commit_with_time_gap("2024-01-01T14:00:00Z", "2024-01-31T14:00:00Z");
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

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "author_committer_time_gap");
        assert!(signal.value.contains("gap_days=30"));
        // Weight: 1.0 + 0.5 * log2(30/7) = 1.0 + 0.5 * log2(4.29) = 1.0 + 0.5 * 2.1 ≈ 2.05
        assert!(signal.weight > 2.0 && signal.weight < 2.2);
    }

    #[test]
    fn time_gap_ignores_small_gap() {
        // 1-day gap should not trigger (below 7-day threshold)
        let baseline = make_baseline_with_commits(10, 14);
        let commit =
            make_commit_with_time_gap("2024-01-01T14:00:00Z", "2024-01-02T14:00:00Z");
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

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn time_gap_ignores_same_timestamp() {
        // Identical timestamps should not trigger
        let baseline = make_baseline_with_commits(10, 14);
        let commit =
            make_commit_with_time_gap("2024-01-01T14:00:00Z", "2024-01-01T14:00:00Z");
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

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn time_gap_weight_scales_with_gap() {
        let baseline = make_baseline_with_commits(10, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = AuthorCommitterTimeGapDetector;

        // 7-day gap (threshold) - weight should be 1.0 (log2(1) = 0)
        let commit_7d =
            make_commit_with_time_gap("2024-01-01T14:00:00Z", "2024-01-08T14:00:00Z");
        let ctx = make_test_context(
            &commit_7d,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 1.0).abs() < 0.01);

        // 14-day gap - weight should be 1.5 (log2(2) = 1)
        let commit_14d =
            make_commit_with_time_gap("2024-01-01T14:00:00Z", "2024-01-15T14:00:00Z");
        let ctx = make_test_context(
            &commit_14d,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 1.5).abs() < 0.01);

        // 56-day gap - weight should be 2.5 (log2(8) = 3)
        let commit_56d =
            make_commit_with_time_gap("2024-01-01T14:00:00Z", "2024-02-26T14:00:00Z");
        let ctx = make_test_context(
            &commit_56d,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 2.5).abs() < 0.01);
    }

    #[test]
    fn time_gap_weight_capped_at_max() {
        // Very large gap (1 year) should be capped at 3.0
        let baseline = make_baseline_with_commits(10, 14);
        let commit =
            make_commit_with_time_gap("2024-01-01T14:00:00Z", "2025-01-01T14:00:00Z");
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

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 3.0).abs() < 0.01);
    }

    #[test]
    fn time_gap_handles_invalid_timestamps() {
        let baseline = make_baseline_with_commits(10, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = AuthorCommitterTimeGapDetector;

        // Invalid author_time
        let commit = make_commit_with_time_gap("invalid", "2024-01-31T14:00:00Z");
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert!(signals.is_empty());

        // Invalid committer_time
        let commit = make_commit_with_time_gap("2024-01-01T14:00:00Z", "invalid");
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert!(signals.is_empty());
    }

    #[test]
    fn time_gap_uses_absolute_value() {
        // Gap where committer_time is before author_time should still trigger
        let baseline = make_baseline_with_commits(10, 14);
        let commit =
            make_commit_with_time_gap("2024-01-31T14:00:00Z", "2024-01-01T14:00:00Z");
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

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("gap_days=30"));
    }
}
