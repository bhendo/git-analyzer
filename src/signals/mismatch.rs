//! Author-committer mismatch detection.

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{CommitContext, SignalDetector};

/// Detects commits where author and committer identities differ
/// after alias normalization, excluding known CI/bot accounts.
pub struct AuthorCommitterMismatchDetector;

impl SignalDetector for AuthorCommitterMismatchDetector {
    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        // Normalize author and committer emails via aliases
        let author_email = ctx.aliases.canonical_email(&ctx.commit.author.email);
        let committer_email = ctx.aliases.canonical_email(&ctx.commit.committer.email);

        // No mismatch if emails match after normalization
        if author_email.eq_ignore_ascii_case(committer_email) {
            return vec![];
        }

        // Skip if committer is a known CI/bot account
        if ctx.ci_allowlist.is_ci_bot(committer_email) {
            return vec![];
        }

        // Calculate weight based on author/committer commit counts
        let author_commits = ctx
            .all_baselines
            .actor(author_email)
            .map(|b| b.total_commits())
            .unwrap_or(0);
        let committer_commits = ctx
            .all_baselines
            .actor(committer_email)
            .map(|b| b.total_commits())
            .unwrap_or(0);

        // Base weight: 1.0
        // +1.0 if author has ≤1 commits (potential impersonation target)
        // +0.5 if committer has 0 commits (unknown committer)
        let mut weight = 1.0;
        if author_commits <= 1 {
            weight += 1.0;
        }
        if committer_commits == 0 {
            weight += 0.5;
        }

        vec![Signal {
            signal_type: "author_committer_mismatch".to_string(),
            value: format!(
                "author={} committer={} author_commits={} committer_commits={}",
                author_email, committer_email, author_commits, committer_commits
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
    fn author_committer_mismatch_basic_detection() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "bob@example.com");
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        // Bob has many commits
        for _ in 0..50 {
            all_baselines.update_size("bob@example.com", 100, 50, 5);
            all_baselines.update_time("bob@example.com", "2024-01-01T14:00:00Z");
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "author_committer_mismatch");
        assert!(signal.value.contains("author=alice@example.com"));
        assert!(signal.value.contains("committer=bob@example.com"));
    }

    #[test]
    fn author_committer_mismatch_no_signal_when_same() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit =
            make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "alice@example.com");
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

        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn author_committer_mismatch_ci_bot_filtered() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_emails(
            100,
            50,
            5,
            14,
            "alice@example.com",
            "github-actions[bot]@users.noreply.github.com",
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::with_defaults();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );

        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "CI bot committer should be filtered");
    }

    #[test]
    fn author_committer_mismatch_weight_tiers() {
        let baseline = make_baseline_with_commits(30, 14);
        let aliases = AliasMap::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();

        // Case 1: Established author (>1 commits), established committer (>0 commits)
        // Base weight only: 1.0
        let mut all_baselines = BaselineStats::default();
        for _ in 0..10 {
            all_baselines.update_size("alice@example.com", 100, 50, 5);
            all_baselines.update_time("alice@example.com", "2024-01-01T14:00:00Z");
            all_baselines.update_size("bob@example.com", 100, 50, 5);
            all_baselines.update_time("bob@example.com", "2024-01-01T14:00:00Z");
        }
        let commit = make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "bob@example.com");
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(
            (signals[0].weight - 1.0).abs() < 0.01,
            "Established author/committer should have base weight 1.0"
        );

        // Case 2: New author (≤1 commits), established committer
        // Base + 1.0 = 2.0
        let mut all_baselines = BaselineStats::default();
        all_baselines.update_size("alice@example.com", 100, 50, 5);
        all_baselines.update_time("alice@example.com", "2024-01-01T14:00:00Z"); // 1 commit
        for _ in 0..10 {
            all_baselines.update_size("bob@example.com", 100, 50, 5);
            all_baselines.update_time("bob@example.com", "2024-01-01T14:00:00Z");
        }
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(
            (signals[0].weight - 2.0).abs() < 0.01,
            "New author should add +1.0 weight"
        );

        // Case 3: New author, unknown committer (0 commits)
        // Base + 1.0 + 0.5 = 2.5
        let mut all_baselines = BaselineStats::default();
        all_baselines.update_size("alice@example.com", 100, 50, 5);
        all_baselines.update_time("alice@example.com", "2024-01-01T14:00:00Z"); // 1 commit
        // bob has 0 commits
        let ctx = make_test_context(
            &commit,
            &aliases,
            &all_baselines,
            &ci_allowlist,
            &sensitive_paths,
        );
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(
            (signals[0].weight - 2.5).abs() < 0.01,
            "New author + unknown committer should have weight 2.5"
        );
    }
}
