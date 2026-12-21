//! Anomaly signal detection for git commits.
//!
//! This module contains various detectors that identify suspicious patterns
//! in git commit history. Each detector implements the `SignalDetector` trait.

mod binary_heavy;
mod first_time;
mod merge_outlier;
mod message_anomaly;
mod mismatch;
mod off_hours;
mod ownership;
mod sensitive_path;
mod size_outlier;
mod time_gap;
mod unsigned;

#[cfg(test)]
pub(crate) mod test_helpers;

use crate::aliases::AliasMap;
use crate::allowlist::CIAllowlist;
use crate::baseline::{ActorBaseline, BaselineStats, SizeStats, Welford};
use crate::git_log::GitCommit;
use crate::report::Signal;
use crate::sensitive_paths::SensitivePathConfig;

// Re-export all detectors
pub use binary_heavy::BinaryHeavyDetector;
pub use first_time::FirstTimeLargeChangeDetector;
pub use merge_outlier::MergeSizeOutlierDetector;
pub use message_anomaly::MessageAnomalyDetector;
pub use mismatch::AuthorCommitterMismatchDetector;
pub use off_hours::OffHoursDetector;
pub use ownership::FileOwnershipAnomalyDetector;
pub use sensitive_path::SensitivePathDetector;
pub use size_outlier::SizeOutlierDetector;
pub use time_gap::AuthorCommitterTimeGapDetector;
pub use unsigned::UnsignedCommitAnomalyDetector;

// Re-export constants for external use and documentation
// OWNERSHIP_DIR_DEPTH is used by scanner.rs
pub use ownership::OWNERSHIP_DIR_DEPTH;

// Re-export DetectorRegistry for CLI use

const PACKAGE_MANAGER_IGNORES: [&str; 12] = [
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "Pipfile.lock",
    "poetry.lock",
    "Gemfile.lock",
    "composer.lock",
    "go.sum",
    "packages.lock.json",
    "packages-lock.json",
];

/// Pre-computed size stats excluding ignored files (lockfiles, etc.)
#[derive(Debug, Clone, Copy, Default)]
pub struct NonIgnoredStats {
    pub additions: u64,
    pub deletions: u64,
    pub files_changed: u64,
}

/// Grouping of size metrics for outlier checking.
#[derive(Debug, Clone, Copy)]
pub struct SizeMetrics {
    pub additions: f64,
    pub deletions: f64,
    pub files_changed: f64,
}

impl SizeMetrics {
    /// Create SizeMetrics from NonIgnoredStats (handles u64 -> f64 conversion).
    pub fn from_non_ignored(stats: &NonIgnoredStats) -> Self {
        Self {
            additions: stats.additions as f64,
            deletions: stats.deletions as f64,
            files_changed: stats.files_changed as f64,
        }
    }

    /// Check if any metric is an outlier. Returns max z-score if any.
    pub fn any_outlier(&self, baseline: &SizeStats, threshold: f64) -> Option<f64> {
        let zscores = [
            compute_zscore_if_outlier(&baseline.additions, self.additions, threshold),
            compute_zscore_if_outlier(&baseline.deletions, self.deletions, threshold),
            compute_zscore_if_outlier(&baseline.files_changed, self.files_changed, threshold),
        ];
        zscores.into_iter().flatten().reduce(f64::max)
    }

    /// Return all outlier details: (label, value, zscore) for each metric that exceeds threshold.
    pub fn all_outliers(
        &self,
        baseline: &SizeStats,
        threshold: f64,
    ) -> Vec<(&'static str, f64, f64)> {
        let checks = [
            ("additions", self.additions, &baseline.additions),
            ("deletions", self.deletions, &baseline.deletions),
            ("files_changed", self.files_changed, &baseline.files_changed),
        ];
        checks
            .into_iter()
            .filter_map(|(label, value, stats)| {
                compute_zscore_if_outlier(stats, value, threshold).map(|z| (label, value, z))
            })
            .collect()
    }
}

/// Context provided to signal detectors for each commit.
pub struct CommitContext<'a> {
    pub commit: &'a GitCommit,
    pub aliases: &'a AliasMap,
    pub all_baselines: &'a BaselineStats,
    pub ci_allowlist: &'a CIAllowlist,
    pub first_commit_window: usize,
    pub actor_commits_remaining: u64,
    /// Pre-computed size stats excluding ignored files.
    pub non_ignored: NonIgnoredStats,
    /// Configuration for detecting sensitive file paths.
    pub sensitive_paths: &'a SensitivePathConfig,
}

/// Trait for implementing anomaly signal detectors.
pub trait SignalDetector {
    /// Returns the unique name of this detector (e.g., "size_outlier").
    fn name(&self) -> &'static str;

    /// Returns a human-readable description of what this detector does.
    fn description(&self) -> &'static str;

    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal>;
}

pub(crate) fn non_ignored_size_stats(commit: &GitCommit) -> NonIgnoredStats {
    let mut stats = NonIgnoredStats::default();

    for file in &commit.files {
        let file_additions = file.additions.unwrap_or(0);
        let file_deletions = file.deletions.unwrap_or(0);
        if !file_is_ignored(&file.path) {
            stats.additions = stats.additions.saturating_add(file_additions);
            stats.deletions = stats.deletions.saturating_add(file_deletions);
            stats.files_changed = stats.files_changed.saturating_add(1);
        }
    }

    stats
}

fn file_is_ignored(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    PACKAGE_MANAGER_IGNORES
        .iter()
        .any(|ignored| name.eq_ignore_ascii_case(ignored))
}

/// Compute z-score if value is an outlier above the mean.
///
/// Returns `Some(zscore)` if:
/// - stddev > 0
/// - value > mean
/// - zscore >= threshold
///
/// Otherwise returns `None`.
pub(crate) fn compute_zscore_if_outlier(stats: &Welford, value: f64, threshold: f64) -> Option<f64> {
    let stddev = stats.stddev().unwrap_or(0.0);
    if stddev <= 0.0 {
        return None;
    }
    let mean = stats.mean();
    if value <= mean {
        return None;
    }
    let zscore = (value - mean) / stddev;
    if zscore < threshold {
        return None;
    }
    Some(zscore)
}

/// Extract directory at specified depth from a file path.
/// depth=2: "src/auth/login.rs" -> "src/auth"
/// depth=1: "src/auth/login.rs" -> "src"
/// Root-level files return empty string.
pub fn extract_directory(path: &str, depth: usize) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() <= 1 {
        return String::new(); // Root-level file
    }
    parts
        .iter()
        .take(depth.min(parts.len() - 1))
        .copied()
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns the default set of signal detectors.
pub fn default_detectors() -> Vec<Box<dyn SignalDetector>> {
    vec![
        Box::new(SizeOutlierDetector),
        Box::new(OffHoursDetector),
        Box::new(AuthorCommitterMismatchDetector),
        Box::new(FirstTimeLargeChangeDetector),
        Box::new(SensitivePathDetector),
        Box::new(FileOwnershipAnomalyDetector),
        Box::new(AuthorCommitterTimeGapDetector),
        Box::new(BinaryHeavyDetector),
        Box::new(MergeSizeOutlierDetector),
        Box::new(MessageAnomalyDetector),
        Box::new(UnsignedCommitAnomalyDetector),
    ]
}

/// Registry for managing and filtering signal detectors.
pub struct DetectorRegistry {
    detectors: Vec<Box<dyn SignalDetector>>,
}

impl DetectorRegistry {
    /// Create a new registry with all default detectors.
    pub fn new() -> Self {
        Self {
            detectors: default_detectors(),
        }
    }

    /// List all available detectors with their names and descriptions.
    pub fn list(&self) -> Vec<(&'static str, &'static str)> {
        self.detectors
            .iter()
            .map(|d| (d.name(), d.description()))
            .collect()
    }

    /// Filter detectors based on enable/disable lists.
    ///
    /// - If `enabled` is non-empty: only include those signals (whitelist mode)
    /// - If `disabled` is non-empty: exclude those signals (blacklist mode)
    /// - If both empty: return all detectors
    pub fn filtered(self, enabled: &[String], disabled: &[String]) -> Vec<Box<dyn SignalDetector>> {
        if !enabled.is_empty() {
            // Whitelist mode: only include explicitly enabled signals
            self.detectors
                .into_iter()
                .filter(|d| enabled.iter().any(|name| name == d.name()))
                .collect()
        } else if !disabled.is_empty() {
            // Blacklist mode: exclude disabled signals
            self.detectors
                .into_iter()
                .filter(|d| !disabled.iter().any(|name| name == d.name()))
                .collect()
        } else {
            // Default: all detectors
            self.detectors
        }
    }

    /// Validate that all provided signal names are valid.
    /// Returns `Ok(())` if all names are valid, or `Err(invalid_names)` if some are not.
    pub fn validate_names(&self, names: &[String]) -> Result<(), Vec<String>> {
        let valid: Vec<&str> = self.detectors.iter().map(|d| d.name()).collect();
        let invalid: Vec<String> = names
            .iter()
            .filter(|n| !valid.contains(&n.as_str()))
            .cloned()
            .collect();
        if invalid.is_empty() {
            Ok(())
        } else {
            Err(invalid)
        }
    }
}

impl Default for DetectorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_directory_handles_various_paths() {
        // Depth 2 cases
        assert_eq!(extract_directory("src/auth/login.rs", 2), "src/auth");
        assert_eq!(extract_directory("src/auth/utils/helper.rs", 2), "src/auth");
        assert_eq!(
            extract_directory(".github/workflows/ci.yml", 2),
            ".github/workflows"
        );

        // Depth 1 cases
        assert_eq!(extract_directory("src/main.rs", 1), "src");
        assert_eq!(extract_directory("src/auth/login.rs", 1), "src");

        // Root-level file returns empty
        assert_eq!(extract_directory("README.md", 2), "");
        assert_eq!(extract_directory("Cargo.toml", 1), "");

        // Single directory level
        assert_eq!(extract_directory("src/main.rs", 2), "src");

        // Deep path with depth 2
        assert_eq!(extract_directory("a/b/c/d/e.rs", 2), "a/b");
    }

    #[test]
    fn registry_lists_all_detectors() {
        let registry = DetectorRegistry::new();
        let list = registry.list();
        assert_eq!(list.len(), 11, "Should have 11 detectors");

        // Verify all expected detector names are present
        let names: Vec<&str> = list.iter().map(|(name, _)| *name).collect();
        assert!(names.contains(&"size_outlier"));
        assert!(names.contains(&"off_hours"));
        assert!(names.contains(&"author_committer_mismatch"));
        assert!(names.contains(&"first_time_large_change"));
        assert!(names.contains(&"sensitive_path"));
        assert!(names.contains(&"file_ownership_anomaly"));
        assert!(names.contains(&"author_committer_time_gap"));
        assert!(names.contains(&"binary_heavy"));
        assert!(names.contains(&"merge_size_outlier"));
        assert!(names.contains(&"message_anomaly"));
        assert!(names.contains(&"unsigned_commit_anomaly"));
    }

    #[test]
    fn registry_filters_disabled_detectors() {
        let registry = DetectorRegistry::new();
        let disabled = vec!["size_outlier".to_string(), "off_hours".to_string()];
        let detectors = registry.filtered(&[], &disabled);

        assert_eq!(detectors.len(), 9, "Should have 9 detectors after disabling 2");

        let names: Vec<&str> = detectors.iter().map(|d| d.name()).collect();
        assert!(!names.contains(&"size_outlier"));
        assert!(!names.contains(&"off_hours"));
        assert!(names.contains(&"author_committer_mismatch"));
    }

    #[test]
    fn registry_filters_enabled_detectors() {
        let registry = DetectorRegistry::new();
        let enabled = vec!["size_outlier".to_string(), "off_hours".to_string()];
        let detectors = registry.filtered(&enabled, &[]);

        assert_eq!(detectors.len(), 2, "Should have only 2 detectors when enabling 2");

        let names: Vec<&str> = detectors.iter().map(|d| d.name()).collect();
        assert!(names.contains(&"size_outlier"));
        assert!(names.contains(&"off_hours"));
    }

    #[test]
    fn registry_validates_signal_names() {
        let registry = DetectorRegistry::new();

        // Valid names should pass
        let valid = vec!["size_outlier".to_string(), "off_hours".to_string()];
        assert!(registry.validate_names(&valid).is_ok());

        // Invalid names should fail
        let invalid = vec!["fake_signal".to_string(), "another_fake".to_string()];
        let result = registry.validate_names(&invalid);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(err.contains(&"fake_signal".to_string()));
        assert!(err.contains(&"another_fake".to_string()));

        // Mixed valid and invalid should report only invalid
        let mixed = vec!["size_outlier".to_string(), "fake_signal".to_string()];
        let result = registry.validate_names(&mixed);
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.len(), 1);
        assert!(err.contains(&"fake_signal".to_string()));
    }

    #[test]
    fn registry_empty_filters_returns_all() {
        let registry = DetectorRegistry::new();
        let detectors = registry.filtered(&[], &[]);
        assert_eq!(detectors.len(), 11, "Should return all detectors with empty filters");
    }
}
