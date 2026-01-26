//! Sensitive path detection for security-critical file modifications.

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{CommitContext, SignalDetector};

/// Detects commits that modify security-sensitive files.
/// Weight is calculated as: base_weight + rarity_bonus
/// where rarity_bonus depends on how often the actor touches sensitive paths.
pub struct SensitivePathDetector;

impl SignalDetector for SensitivePathDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        if ctx.sensitive_paths.is_empty() {
            return vec![];
        }

        // Collect all matches from files in this commit
        let mut all_matches = Vec::new();
        for file in &ctx.commit.files {
            let matches = ctx.sensitive_paths.find_matches(&file.path);
            all_matches.extend(matches);
        }

        if all_matches.is_empty() {
            return vec![];
        }

        // Calculate rarity bonus based on actor's touch rate
        let touch_rate = baseline.sensitive_touch_rate();
        let rarity_bonus = if touch_rate < 0.05 {
            1.0
        } else if touch_rate < 0.10 {
            0.5
        } else {
            0.0
        };

        // Find the highest base weight among matches
        let max_base_weight: f64 = all_matches
            .iter()
            .map(|m| m.category.base_weight())
            .fold(0.0, f64::max);

        let weight = max_base_weight + rarity_bonus;

        // Format paths for output: path(pattern)
        let paths_str: Vec<String> = all_matches
            .iter()
            .map(|m| format!("{}({})", m.path, m.pattern))
            .collect();

        vec![Signal {
            signal_type: "sensitive_path".to_string(),
            value: format!(
                "paths=[{}] touch_rate={:.3} files={}",
                paths_str.join(", "),
                touch_rate,
                all_matches.len()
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
    use crate::git_log::GitFileStat;
    use crate::sensitive_paths::SensitivePathConfig;
    use crate::signals::test_helpers::*;

    #[test]
    fn sensitive_path_detects_cicd_files() {
        let mut baseline = make_baseline_with_commits(30, 14);
        baseline.sensitive_path_touches = 0; // No prior sensitive touches
        let mut commit = make_commit(100, 50, 1, 14);
        commit.files = vec![GitFileStat {
            additions: Some(100),
            deletions: Some(50),
            path: ".github/workflows/ci.yml".to_string(),
        }];
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::with_defaults();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = SensitivePathDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "sensitive_path");
        assert!(signal.value.contains(".github/workflows/ci.yml"));
        // Base weight 1.0 (CI/CD) + rarity bonus 1.0 (touch_rate=0) = 2.0
        assert!((signal.weight - 2.0).abs() < 0.01);
    }

    #[test]
    fn sensitive_path_detects_dependency_files() {
        let mut baseline = make_baseline_with_commits(30, 14);
        baseline.sensitive_path_touches = 2; // touch_rate = 2/30 = 0.067 (< 10%)
        let mut commit = make_commit(100, 50, 1, 14);
        commit.files = vec![GitFileStat {
            additions: Some(100),
            deletions: Some(50),
            path: "Cargo.toml".to_string(),
        }];
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::with_defaults();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = SensitivePathDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "sensitive_path");
        // Base weight 0.5 (Dependency) + rarity bonus 0.5 (touch_rate < 10%) = 1.0
        assert!((signal.weight - 1.0).abs() < 0.01);
    }

    #[test]
    fn sensitive_path_no_signal_for_regular_files() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(100, 50, 5, 14); // Regular files (file0.rs, etc.)
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::with_defaults();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = SensitivePathDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn sensitive_path_lower_bonus_for_frequent_touchers() {
        let mut baseline = make_baseline_with_commits(30, 14);
        baseline.sensitive_path_touches = 15; // touch_rate = 15/30 = 50% (no bonus)
        let mut commit = make_commit(100, 50, 1, 14);
        commit.files = vec![GitFileStat {
            additions: Some(100),
            deletions: Some(50),
            path: ".gitlab-ci.yml".to_string(),
        }];
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::with_defaults();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = SensitivePathDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        // Base weight 1.0 (CI/CD) + rarity bonus 0.0 (touch_rate >= 10%) = 1.0
        assert!((signal.weight - 1.0).abs() < 0.01);
    }
}
