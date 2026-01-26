//! File ownership anomaly detection for unfamiliar directory access.

use std::collections::HashSet;

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{extract_directory, CommitContext, SignalDetector};

pub const OWNERSHIP_DIR_DEPTH: usize = 2;
pub const UNFAMILIAR_THRESHOLD: f64 = 0.5;
pub const MIN_COMMITS_FOR_OWNERSHIP: u64 = 5;

/// Detects commits where a contributor modifies files in directories
/// they have never touched before.
pub struct FileOwnershipAnomalyDetector;

impl SignalDetector for FileOwnershipAnomalyDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        // Require minimum commit history to establish baseline
        if baseline.total_commits() < MIN_COMMITS_FOR_OWNERSHIP {
            return vec![];
        }
        if ctx.commit.files.is_empty() {
            return vec![];
        }

        // Collect unfamiliar directories and count sensitive path touches
        let mut unfamiliar_dirs: HashSet<String> = HashSet::new();
        let mut unfamiliar_file_count = 0u64;
        let mut unfamiliar_sensitive_count = 0u64;

        for file in &ctx.commit.files {
            let dir = extract_directory(&file.path, OWNERSHIP_DIR_DEPTH);
            if dir.is_empty() {
                // Root-level files are not tracked for ownership
                continue;
            }
            if !baseline.touched_directories.contains(&dir) {
                unfamiliar_dirs.insert(dir);
                unfamiliar_file_count += 1;
                if ctx.sensitive_paths.matches(&file.path) {
                    unfamiliar_sensitive_count += 1;
                }
            }
        }

        let total_files = ctx.commit.files.len() as f64;
        let unfamiliar_ratio = unfamiliar_file_count as f64 / total_files;

        if unfamiliar_ratio <= UNFAMILIAR_THRESHOLD {
            return vec![];
        }

        // Calculate weight with bonuses
        let mut weight = 1.0;

        // New contributor bonus: within first-commit window
        if ctx.first_commit_window > 0
            && ctx.actor_commits_remaining > 0
            && ctx.actor_commits_remaining <= ctx.first_commit_window as u64
        {
            weight += 1.0;
        }

        // Sensitive path bonus
        if unfamiliar_sensitive_count > 0 {
            weight += 0.5;
        }

        // High unfamiliar bonus (>80%)
        if unfamiliar_ratio > 0.8 {
            weight += 0.5;
        }

        let dirs_list: Vec<_> = unfamiliar_dirs.into_iter().take(5).collect();

        vec![Signal {
            signal_type: "file_ownership_anomaly".to_string(),
            value: format!(
                "unfamiliar_ratio={:.2} dirs=[{}] sensitive={}",
                unfamiliar_ratio,
                dirs_list.join(", "),
                unfamiliar_sensitive_count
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
    use crate::signals::non_ignored_size_stats;
    use crate::signals::test_helpers::*;
    use crate::signals::CommitContext;

    #[test]
    fn file_ownership_anomaly_detects_unfamiliar_dirs() {
        // Actor has touched src/utils, now touches src/auth (unfamiliar)
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs", "src/auth/logout.rs"], 14);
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

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "file_ownership_anomaly");
        assert!(signal.value.contains("unfamiliar_ratio=1.00"));
        assert!(signal.value.contains("src/auth"));
    }

    #[test]
    fn file_ownership_anomaly_no_signal_when_familiar() {
        // Actor has touched src/auth before
        let baseline = make_baseline_with_directories(10, 14, &["src/auth"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs", "src/auth/logout.rs"], 14);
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

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn file_ownership_anomaly_respects_threshold() {
        // 1 familiar, 1 unfamiliar = 50% unfamiliar, which is <= threshold (no signal)
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/utils/helper.rs", "src/auth/login.rs"], 14);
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

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(
            signals.is_empty(),
            "50% unfamiliar should not trigger (threshold is >50%)"
        );
    }

    #[test]
    fn file_ownership_anomaly_triggers_above_threshold() {
        // 1 familiar, 2 unfamiliar = 66.7% unfamiliar (above threshold)
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(
            &[
                "src/utils/helper.rs",
                "src/auth/login.rs",
                "src/auth/logout.rs",
            ],
            14,
        );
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

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("unfamiliar_ratio=0.67"));
    }

    #[test]
    fn file_ownership_anomaly_new_contributor_bonus() {
        // Actor within first-commit window gets +1.0 bonus
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs"], 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 2, // within window
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        // Base 1.0 + new contributor 1.0 + high ratio 0.5 = 2.5
        assert!((signals[0].weight - 2.5).abs() < 0.01);
    }

    #[test]
    fn file_ownership_anomaly_sensitive_path_bonus() {
        // Unfamiliar sensitive paths get +0.5 bonus
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&[".github/workflows/ci.yml"], 14);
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

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        // Base 1.0 + sensitive 0.5 + high ratio 0.5 = 2.0
        assert!((signals[0].weight - 2.0).abs() < 0.01);
    }

    #[test]
    fn file_ownership_anomaly_requires_minimum_commits() {
        // Actor with only 4 commits should not trigger (requires 5)
        let baseline = make_baseline_with_directories(4, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs"], 14);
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

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(
            signals.is_empty(),
            "Actor with <5 commits should not trigger signal"
        );
    }

    #[test]
    fn file_ownership_anomaly_ignores_root_level_files() {
        // Root-level files should not count toward unfamiliar ratio
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["README.md", "Cargo.toml"], 14);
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

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(
            signals.is_empty(),
            "Root-level files should not trigger ownership signal"
        );
    }

    #[test]
    fn file_ownership_anomaly_high_ratio_bonus() {
        // >80% unfamiliar gets +0.5 bonus
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        // 5 unfamiliar files = 100% unfamiliar
        let commit = make_commit_with_paths(
            &[
                "src/auth/a.rs",
                "src/auth/b.rs",
                "src/auth/c.rs",
                "src/auth/d.rs",
                "src/auth/e.rs",
            ],
            14,
        );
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

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        // Base 1.0 + high ratio 0.5 = 1.5
        assert!((signals[0].weight - 1.5).abs() < 0.01);
    }
}
