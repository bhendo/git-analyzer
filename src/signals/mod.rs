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

// Re-export constants for external use and documentation
// OWNERSHIP_DIR_DEPTH is used by scanner.rs
pub use ownership::OWNERSHIP_DIR_DEPTH;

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
    ]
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
}
