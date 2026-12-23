//! Author-committer mismatch detection.

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{CommitContext, SignalDetector, SignalKind};

/// Detects commits where author and committer identities differ
/// after alias normalization, excluding known CI/bot accounts.
pub struct AuthorCommitterMismatchDetector;

impl SignalDetector for AuthorCommitterMismatchDetector {
    fn name(&self) -> &'static str {
        "author_committer_mismatch"
    }

    fn description(&self) -> &'static str {
        "Detect commits where author and committer differ"
    }

    fn kind(&self) -> SignalKind {
        SignalKind::Identity
    }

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
    use crate::signals::test_helpers::{
        TestFixture, make_baseline_with_commits, make_commit_with_emails,
    };

    #[test]
    fn author_committer_mismatch_basic_detection() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit =
            make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "bob@example.com");
        let mut fixture = TestFixture::new();
        // Bob has many commits
        for _ in 0..50 {
            fixture
                .all_baselines
                .update_size("bob@example.com", 100, 50, 5);
            fixture
                .all_baselines
                .update_time("bob@example.com", "2024-01-01T14:00:00Z");
        }
        let ctx = fixture.context(&commit);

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
        let fixture = TestFixture::new();
        let ctx = fixture.context(&commit);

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
        let fixture = TestFixture::with_ci_defaults();
        let ctx = fixture.context(&commit);

        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "CI bot committer should be filtered");
    }

    #[test]
    fn author_committer_mismatch_weight_tiers() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit =
            make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "bob@example.com");
        let detector = AuthorCommitterMismatchDetector;

        // Case 1: Established author (>1 commits), established committer (>0 commits)
        // Base weight only: 1.0
        let mut fixture = TestFixture::new();
        for _ in 0..10 {
            fixture
                .all_baselines
                .update_size("alice@example.com", 100, 50, 5);
            fixture
                .all_baselines
                .update_time("alice@example.com", "2024-01-01T14:00:00Z");
            fixture
                .all_baselines
                .update_size("bob@example.com", 100, 50, 5);
            fixture
                .all_baselines
                .update_time("bob@example.com", "2024-01-01T14:00:00Z");
        }
        let ctx = fixture.context(&commit);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(
            (signals[0].weight - 1.0).abs() < 0.01,
            "Established author/committer should have base weight 1.0"
        );

        // Case 2: New author (≤1 commits), established committer
        // Base + 1.0 = 2.0
        let mut fixture = TestFixture::new();
        fixture
            .all_baselines
            .update_size("alice@example.com", 100, 50, 5);
        fixture
            .all_baselines
            .update_time("alice@example.com", "2024-01-01T14:00:00Z"); // 1 commit
        for _ in 0..10 {
            fixture
                .all_baselines
                .update_size("bob@example.com", 100, 50, 5);
            fixture
                .all_baselines
                .update_time("bob@example.com", "2024-01-01T14:00:00Z");
        }
        let ctx = fixture.context(&commit);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(
            (signals[0].weight - 2.0).abs() < 0.01,
            "New author should add +1.0 weight"
        );

        // Case 3: New author, unknown committer (0 commits)
        // Base + 1.0 + 0.5 = 2.5
        let mut fixture = TestFixture::new();
        fixture
            .all_baselines
            .update_size("alice@example.com", 100, 50, 5);
        fixture
            .all_baselines
            .update_time("alice@example.com", "2024-01-01T14:00:00Z"); // 1 commit
        // bob has 0 commits
        let ctx = fixture.context(&commit);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(
            (signals[0].weight - 2.5).abs() < 0.01,
            "New author + unknown committer should have weight 2.5"
        );
    }
}
