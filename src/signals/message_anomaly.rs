//! Message anomaly detection for commits with unusual message patterns.

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{CommitContext, SignalDetector};

/// Minimum message length (chars) below which a message is considered "short".
pub const MIN_MESSAGE_LENGTH: usize = 10;

/// Generic message patterns to check (case-insensitive).
const GENERIC_PATTERNS: [&str; 6] = ["fix", "update", "changes", "wip", "tmp", "test"];

/// Z-score threshold for considering a commit "large" (for generic message check).
const GENERIC_LARGE_COMMIT_ZSCORE: f64 = 2.0;

/// Z-score threshold for message length deviation.
const MIN_MESSAGE_LENGTH_ZSCORE: f64 = 2.0;

/// Minimum commits before triggering length deviation signal.
const MIN_COMMITS_FOR_LENGTH_SIGNAL: u64 = 5;

/// Fixed weight for short/empty message anomaly.
const WEIGHT_EMPTY_SHORT: f64 = 0.5;

/// Fixed weight for generic message on large commit.
const WEIGHT_GENERIC_LARGE: f64 = 0.5;

/// Fixed weight for message length deviation.
const WEIGHT_LENGTH_DEVIATION: f64 = 0.5;

/// Maximum length of message snippet in signal output.
const MESSAGE_SNIPPET_LENGTH: usize = 30;

/// Detects commits with unusual message patterns.
///
/// Anomalies detected:
/// - Empty or short messages (< 10 chars)
/// - Generic messages ("fix", "update", etc.) on large commits
/// - Messages with "fixup!" or "squash!" prefixes
/// - Message length significantly shorter than actor's typical patterns
pub struct MessageAnomalyDetector;

impl SignalDetector for MessageAnomalyDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        let mut signals = Vec::new();
        let message = ctx.commit.message.trim();
        let msg_len = message.len();

        // Check for empty/short messages
        if msg_len < MIN_MESSAGE_LENGTH {
            let snippet = truncate_message(message, MESSAGE_SNIPPET_LENGTH);
            signals.push(Signal {
                signal_type: "message_anomaly".to_string(),
                value: format!("type=short len={} msg={:?}", msg_len, snippet),
                weight: WEIGHT_EMPTY_SHORT,
            });
            return signals; // Short message, don't check other patterns
        }

        // Check for fixup!/squash! prefixes (these are intentionally temporary commits)
        let msg_lower = message.to_lowercase();
        if msg_lower.starts_with("fixup!") || msg_lower.starts_with("squash!") {
            let snippet = truncate_message(message, MESSAGE_SNIPPET_LENGTH);
            signals.push(Signal {
                signal_type: "message_anomaly".to_string(),
                value: format!("type=fixup_squash len={} msg={:?}", msg_len, snippet),
                weight: WEIGHT_EMPTY_SHORT,
            });
            return signals;
        }

        // Check for generic message on large commit
        if is_generic_message(&msg_lower) && is_large_commit(ctx, baseline) {
            let snippet = truncate_message(message, MESSAGE_SNIPPET_LENGTH);
            signals.push(Signal {
                signal_type: "message_anomaly".to_string(),
                value: format!("type=generic_on_large len={} msg={:?}", msg_len, snippet),
                weight: WEIGHT_GENERIC_LARGE,
            });
        }

        // Check for message length deviation from actor's baseline
        if let Some(signal) = check_length_deviation(msg_len, message, baseline) {
            signals.push(signal);
        }

        signals
    }
}

/// Check if the message matches a generic pattern.
fn is_generic_message(msg_lower: &str) -> bool {
    // Get first word/token
    let first_word = msg_lower.split_whitespace().next().unwrap_or("");
    GENERIC_PATTERNS.iter().any(|pattern| first_word == *pattern)
}

/// Check if the commit is considered "large" based on size metrics.
fn is_large_commit(ctx: &CommitContext, baseline: &ActorBaseline) -> bool {
    // Check additions z-score
    if let Some(stddev) = baseline.size.additions.stddev() {
        if stddev > 0.0 {
            let mean = baseline.size.additions.mean();
            let value = ctx.non_ignored.additions as f64;
            if value > mean {
                let zscore = (value - mean) / stddev;
                if zscore >= GENERIC_LARGE_COMMIT_ZSCORE {
                    return true;
                }
            }
        }
    }

    // Check deletions z-score
    if let Some(stddev) = baseline.size.deletions.stddev() {
        if stddev > 0.0 {
            let mean = baseline.size.deletions.mean();
            let value = ctx.non_ignored.deletions as f64;
            if value > mean {
                let zscore = (value - mean) / stddev;
                if zscore >= GENERIC_LARGE_COMMIT_ZSCORE {
                    return true;
                }
            }
        }
    }

    // Check files_changed z-score
    if let Some(stddev) = baseline.size.files_changed.stddev() {
        if stddev > 0.0 {
            let mean = baseline.size.files_changed.mean();
            let value = ctx.non_ignored.files_changed as f64;
            if value > mean {
                let zscore = (value - mean) / stddev;
                if zscore >= GENERIC_LARGE_COMMIT_ZSCORE {
                    return true;
                }
            }
        }
    }

    false
}

/// Check if the message length deviates significantly from actor's baseline.
fn check_length_deviation(msg_len: usize, message: &str, baseline: &ActorBaseline) -> Option<Signal> {
    // Need minimum commits to establish baseline
    if baseline.total_commits() < MIN_COMMITS_FOR_LENGTH_SIGNAL {
        return None;
    }

    let stddev = baseline.message_length.stddev()?;
    if stddev <= 0.0 {
        return None;
    }

    let mean = baseline.message_length.mean();
    let value = msg_len as f64;

    // Only trigger if message is significantly shorter than usual
    if value >= mean {
        return None;
    }

    let zscore = (mean - value) / stddev;
    if zscore < MIN_MESSAGE_LENGTH_ZSCORE {
        return None;
    }

    let snippet = truncate_message(message, MESSAGE_SNIPPET_LENGTH);
    Some(Signal {
        signal_type: "message_anomaly".to_string(),
        value: format!(
            "type=length_outlier len={} mean={:.0} z={:.2} msg={:?}",
            msg_len, mean, zscore, snippet
        ),
        weight: WEIGHT_LENGTH_DEVIATION,
    })
}

/// Truncate message to specified length for display.
fn truncate_message(message: &str, max_len: usize) -> String {
    if message.len() <= max_len {
        message.to_string()
    } else {
        format!("{}...", &message[..max_len])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aliases::AliasMap;
    use crate::allowlist::CIAllowlist;
    use crate::baseline::BaselineStats;
    use crate::git_log::{GitCommit, GitFileStat, GitPerson};
    use crate::sensitive_paths::SensitivePathConfig;
    use crate::signals::test_helpers::*;

    fn make_commit_with_message(message: &str, additions: u64, deletions: u64, files: usize) -> GitCommit {
        let mut file_stats = Vec::new();
        if files > 0 {
            let base_add = additions / files as u64;
            let base_del = deletions / files as u64;
            for i in 0..files {
                file_stats.push(GitFileStat {
                    additions: Some(base_add),
                    deletions: Some(base_del),
                    path: format!("file{}.rs", i),
                });
            }
        }
        GitCommit {
            sha: "abc123".to_string(),
            author: GitPerson {
                name: "Author".to_string(),
                email: "test@example.com".to_string(),
            },
            committer: GitPerson {
                name: "Committer".to_string(),
                email: "test@example.com".to_string(),
            },
            author_time: "2024-01-01T14:00:00Z".to_string(),
            committer_time: "2024-01-01T14:00:00Z".to_string(),
            parents: vec![],
            message: message.to_string(),
            files: file_stats,
            additions,
            deletions,
        }
    }

    fn make_baseline_with_message_lengths(n: u64, mean_msg_len: f64) -> ActorBaseline {
        let mut baseline = make_baseline_with_commits(n, 14);
        // Add message length data with some variance
        for i in 0..n {
            let noise = (i as f64 % 10.0) - 5.0; // -5 to +4 variance
            baseline.message_length.update(mean_msg_len + noise);
        }
        baseline
    }

    #[test]
    fn empty_message_triggers_signal() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_message("", 100, 50, 5);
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

        let detector = MessageAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].signal_type, "message_anomaly");
        assert!(signals[0].value.contains("type=short"));
        assert!(signals[0].value.contains("len=0"));
        assert!((signals[0].weight - WEIGHT_EMPTY_SHORT).abs() < 0.01);
    }

    #[test]
    fn short_message_triggers_signal() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_message("fix bug", 100, 50, 5);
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

        let detector = MessageAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].signal_type, "message_anomaly");
        assert!(signals[0].value.contains("type=short"));
        assert!(signals[0].value.contains("len=7"));
    }

    #[test]
    fn normal_message_no_signal() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_message(
            "Add user authentication with OAuth2 support",
            100, 50, 5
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

        let detector = MessageAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn generic_on_large_commit_triggers() {
        // Baseline with small commits
        let mut baseline = ActorBaseline::default();
        for _ in 0..30 {
            baseline.size.additions.update(50.0);
            baseline.size.deletions.update(20.0);
            baseline.size.files_changed.update(3.0);
            baseline.hourly_histogram[14] += 1;
        }
        // Add variance
        baseline.size.additions.update(60.0);
        baseline.size.deletions.update(25.0);

        // Large commit with generic message
        let commit = make_commit_with_message("fix", 500, 100, 20);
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

        let detector = MessageAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        // Should get short message signal (since "fix" is < 10 chars)
        assert!(!signals.is_empty());
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "message_anomaly");
        // "fix" is only 3 chars, so short message triggers first
        assert!(signal.value.contains("type=short"));
    }

    #[test]
    fn generic_longer_message_on_large_commit_triggers() {
        // Baseline with small commits
        let mut baseline = ActorBaseline::default();
        for _ in 0..30 {
            baseline.size.additions.update(50.0);
            baseline.size.deletions.update(20.0);
            baseline.size.files_changed.update(3.0);
            baseline.hourly_histogram[14] += 1;
        }
        baseline.size.additions.update(60.0);

        // Large commit with generic message that's >= 10 chars
        let commit = make_commit_with_message("fix something", 500, 100, 20);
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

        let detector = MessageAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(!signals.is_empty());
        let signal = signals.iter().find(|s| s.value.contains("type=generic_on_large"));
        assert!(signal.is_some(), "Should find generic_on_large signal");
        assert!((signal.unwrap().weight - WEIGHT_GENERIC_LARGE).abs() < 0.01);
    }

    #[test]
    fn generic_on_small_commit_no_signal() {
        // Baseline with medium commits
        let mut baseline = ActorBaseline::default();
        for _ in 0..30 {
            baseline.size.additions.update(100.0);
            baseline.size.deletions.update(50.0);
            baseline.size.files_changed.update(5.0);
            baseline.hourly_histogram[14] += 1;
        }
        // Add variance
        for i in 0..10 {
            baseline.size.additions.update(100.0 + i as f64 * 5.0);
        }

        // Small commit with generic message (but message >= 10 chars)
        let commit = make_commit_with_message("update things", 50, 20, 3);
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

        let detector = MessageAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        // Should not trigger - commit is not large
        let generic_signal = signals.iter().find(|s| s.value.contains("type=generic_on_large"));
        assert!(generic_signal.is_none(), "Should not trigger generic_on_large for small commit");
    }

    #[test]
    fn length_deviation_triggers() {
        // Baseline with long messages
        let baseline = make_baseline_with_message_lengths(30, 80.0);

        // Short message that's still >= 10 chars but way below mean
        let commit = make_commit_with_message("Minor change", 100, 50, 5);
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

        let detector = MessageAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        let length_signal = signals.iter().find(|s| s.value.contains("type=length_outlier"));
        assert!(length_signal.is_some(), "Should find length_outlier signal");
        let signal = length_signal.unwrap();
        assert!(signal.value.contains("len=12"));
        assert!(signal.value.contains("mean=80"));
        assert!((signal.weight - WEIGHT_LENGTH_DEVIATION).abs() < 0.01);
    }

    #[test]
    fn length_deviation_needs_baseline() {
        // Baseline with too few commits
        let mut baseline = ActorBaseline::default();
        for _ in 0..3 {
            baseline.message_length.update(80.0);
            baseline.hourly_histogram[14] += 1;
        }

        // Short message that would be deviation if baseline existed
        let commit = make_commit_with_message("Minor change", 100, 50, 5);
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

        let detector = MessageAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        let length_signal = signals.iter().find(|s| s.value.contains("type=length_outlier"));
        assert!(length_signal.is_none(), "Should not trigger length_outlier without enough baseline commits");
    }

    #[test]
    fn fixup_squash_messages_trigger() {
        let baseline = make_baseline_with_commits(30, 14);

        // fixup! message
        let commit = make_commit_with_message("fixup! Add authentication", 100, 50, 5);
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

        let detector = MessageAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("type=fixup_squash"));

        // squash! message
        let commit2 = make_commit_with_message("squash! Previous commit", 100, 50, 5);
        let ctx2 = make_test_context(
            &commit2,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let signals2 = detector.detect(&ctx2, &baseline);
        assert_eq!(signals2.len(), 1);
        assert!(signals2[0].value.contains("type=fixup_squash"));
    }

    #[test]
    fn truncate_message_works() {
        assert_eq!(truncate_message("short", 30), "short");
        assert_eq!(
            truncate_message("this is a very long message that exceeds the limit", 30),
            "this is a very long message th..."
        );
    }
}
