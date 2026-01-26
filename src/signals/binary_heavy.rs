//! Binary-heavy commit detection for commits with many binary files.

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{CommitContext, SignalDetector};

pub const BINARY_HEAVY_THRESHOLD: f64 = 0.5; // 50% binary files triggers signal
pub const MIN_FILES_FOR_BINARY_SIGNAL: usize = 2; // Minimum files to avoid single-file false positives

/// Detects commits with a high ratio of binary files.
/// Binary files can hide malicious payloads and are harder to review.
pub struct BinaryHeavyDetector;

impl SignalDetector for BinaryHeavyDetector {
    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        let total_files = ctx.commit.files.len();
        if total_files < MIN_FILES_FOR_BINARY_SIGNAL {
            return vec![];
        }

        let binary_count = ctx
            .commit
            .files
            .iter()
            .filter(|f| f.additions.is_none() && f.deletions.is_none())
            .count();

        if binary_count == 0 {
            return vec![];
        }

        let ratio = binary_count as f64 / total_files as f64;
        if ratio < BINARY_HEAVY_THRESHOLD {
            return vec![];
        }

        // Weight scales with ratio and binary file count
        // Formula: ratio * (1 + 0.5 * log2(binary_count)), capped at 3.0
        let weight = (ratio * (1.0 + 0.5 * (binary_count as f64).log2())).min(3.0);

        vec![Signal {
            signal_type: "binary_heavy".to_string(),
            value: format!(
                "binary={} total={} ratio={:.2}",
                binary_count, total_files, ratio
            ),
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
    fn binary_heavy_detects_majority_binary() {
        // 1 text file, 2 binary files = 66.7% binary (above threshold)
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(1, 2);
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

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "binary_heavy");
        assert!(signal.value.contains("binary=2"));
        assert!(signal.value.contains("total=3"));
        assert!(signal.value.contains("ratio=0.67"));
    }

    #[test]
    fn binary_heavy_ignores_minority_binary() {
        // 3 text files, 1 binary file = 25% binary (below threshold)
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(3, 1);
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

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "25% binary should not trigger signal");
    }

    #[test]
    fn binary_heavy_ignores_no_binary_files() {
        // All text files
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(5, 0);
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

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn binary_heavy_ignores_single_file_commits() {
        // Single binary file should not trigger (minimum 2 files required)
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(0, 1);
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

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "Single file commit should not trigger");
    }

    #[test]
    fn binary_heavy_detects_all_binary() {
        // All binary files
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(0, 5);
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

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert!(signal.value.contains("ratio=1.00"));
    }

    #[test]
    fn binary_heavy_weight_scales_with_count() {
        let baseline = make_baseline_with_commits(10, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = BinaryHeavyDetector;

        // 2 binary files (100% ratio)
        let commit_2 = make_commit_with_binary_files(0, 2);
        let ctx = make_test_context(
            &commit_2,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        let weight_2 = signals[0].weight;

        // 8 binary files (100% ratio) - should have higher weight due to log scaling
        let commit_8 = make_commit_with_binary_files(0, 8);
        let ctx = make_test_context(
            &commit_8,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        let weight_8 = signals[0].weight;

        assert!(
            weight_8 > weight_2,
            "More binary files should result in higher weight"
        );
    }

    #[test]
    fn binary_heavy_threshold_boundary() {
        let baseline = make_baseline_with_commits(10, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = BinaryHeavyDetector;

        // Just below 50% (2 text, 1 binary = 33%) - should NOT trigger
        let commit_33 = make_commit_with_binary_files(2, 1);
        let ctx = make_test_context(
            &commit_33,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert!(
            signals.is_empty(),
            "33% binary should not trigger (below 50% threshold)"
        );

        // Exactly 50% binary (1 text, 1 binary) - should trigger (>= threshold)
        let commit_50 = make_commit_with_binary_files(1, 1);
        let ctx = make_test_context(
            &commit_50,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1, "Exactly 50% should trigger");

        // Above 50% (1 text, 2 binary = 66.7%) - should trigger
        let commit_67 = make_commit_with_binary_files(1, 2);
        let ctx = make_test_context(
            &commit_67,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1, "Above 50% should trigger");
    }
}
