//! Unsigned commit anomaly detection.
//!
//! An unsigned commit is unremarkable in most repositories. It stands out when
//! the identity behind it normally signs: whoever made the commit either chose
//! not to sign or did not have the key.

use crate::baseline::{ActorBaseline, SigningCount};
use crate::report::Signal;
use crate::scanner::committer_key;

use super::{CommitContext, SignalDetector, SignalKind};

/// Share of signed commits at or above which an identity "normally signs".
pub const SIGNED_RATE_THRESHOLD: f64 = 0.8;
/// Commits an identity needs before its signing rate means anything.
pub const MIN_COMMITS_FOR_SIGNING_SIGNAL: u64 = 5;

/// Detects unsigned commits from identities whose commits are normally signed.
///
/// Two rates are checked, because a commit names two identities:
/// - the author's: are commits authored under this email normally signed?
/// - the committer's: does whoever commits under this email normally sign?
///   The committer is the one who creates the signature, so this also covers
///   hosting-service identities whose commits are always signed.
///
/// Signature presence is read from the commit object and is not verified.
pub struct UnsignedCommitAnomalyDetector;

impl SignalDetector for UnsignedCommitAnomalyDetector {
    fn name(&self) -> &'static str {
        "unsigned_commit_anomaly"
    }

    fn description(&self) -> &'static str {
        "Detect unsigned commits from identities that normally sign"
    }

    fn kind(&self) -> SignalKind {
        SignalKind::Signing
    }

    fn applies_to_copies(&self) -> bool {
        true
    }

    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        if ctx.commit.signature.is_signed() {
            return vec![];
        }

        let author_count = SigningCount {
            signed: baseline.signed_commits,
            total: baseline.total_commits(),
        };
        // A cherry-pick is signed, or not, by whoever made the copy. What the
        // author usually does says nothing about it.
        let author_normally_signed = !ctx.is_copy && normally_signs(author_count);

        let committer = committer_key(ctx.commit, ctx.aliases);
        let committer_count = ctx.all_baselines.committer_signing(committer);
        let committer_normally_signs = normally_signs(committer_count);

        if !author_normally_signed && !committer_normally_signs {
            return vec![];
        }

        let mut weight: f64 = 1.0;
        if author_normally_signed {
            weight += 0.5;
        }
        if committer_normally_signs {
            weight += 0.5;
        }

        vec![Signal {
            signal_type: "unsigned_commit_anomaly".to_string(),
            value: format!(
                "author_signed={}/{} committer={} committer_signed={}/{}",
                author_count.signed,
                author_count.total,
                committer,
                committer_count.signed,
                committer_count.total
            ),
            weight: weight.min(2.0),
        }]
    }
}

fn normally_signs(count: SigningCount) -> bool {
    count.total >= MIN_COMMITS_FOR_SIGNING_SIGNAL && count.rate() >= SIGNED_RATE_THRESHOLD
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_helpers::{
        TestFixture, make_baseline_with_commits, make_commit_with_emails,
    };
    use crate::signature::{SignatureInfo, SignatureKind};

    const AUTHOR: &str = "dev@example.com";
    const WEB: &str = "noreply@github.com";

    /// Baseline for an author with `total` commits, `signed` of them signed.
    fn author_baseline(total: u64, signed: u64) -> ActorBaseline {
        let mut baseline = make_baseline_with_commits(total, 14);
        baseline.signed_commits = signed;
        baseline
    }

    /// Fixture where `committer` committed `total` commits, `signed` of them signed.
    fn fixture_with_committer(committer: &str, total: u64, signed: u64) -> TestFixture {
        let mut fixture = TestFixture::new();
        for i in 0..total {
            fixture
                .all_baselines
                .update_signing("someone@example.com", committer, i < signed);
        }
        fixture
    }

    #[test]
    fn signed_commit_never_fires() {
        let mut commit = make_commit_with_emails(10, 5, 1, 14, AUTHOR, AUTHOR);
        commit.signature = SignatureInfo {
            kind: SignatureKind::Ssh,
            key: None,
        };
        let fixture = fixture_with_committer(AUTHOR, 50, 50);
        let ctx = fixture.context(&commit);

        let signals = UnsignedCommitAnomalyDetector.detect(&ctx, &author_baseline(50, 50));
        assert!(signals.is_empty());
    }

    #[test]
    fn unsigned_commit_from_identity_that_always_signs() {
        // Author and committer are the same identity and it signs 49 of 50.
        let commit = make_commit_with_emails(10, 5, 1, 14, AUTHOR, AUTHOR);
        let fixture = fixture_with_committer(AUTHOR, 50, 49);
        let ctx = fixture.context(&commit);

        let signals = UnsignedCommitAnomalyDetector.detect(&ctx, &author_baseline(50, 49));

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "unsigned_commit_anomaly");
        assert!((signal.weight - 2.0).abs() < 0.01);
        assert!(signal.value.contains("author_signed=49/50"));
        assert!(signal.value.contains("committer_signed=49/50"));
    }

    #[test]
    fn unsigned_commit_in_repo_where_nobody_signs_is_quiet() {
        let commit = make_commit_with_emails(10, 5, 1, 14, AUTHOR, AUTHOR);
        let fixture = fixture_with_committer(AUTHOR, 50, 0);
        let ctx = fixture.context(&commit);

        let signals = UnsignedCommitAnomalyDetector.detect(&ctx, &author_baseline(50, 0));
        assert!(signals.is_empty());
    }

    #[test]
    fn author_condition_alone() {
        // Authored commits are normally signed, but this one was committed by
        // an identity with no signing history.
        let commit = make_commit_with_emails(10, 5, 1, 14, AUTHOR, "stranger@example.com");
        let fixture = TestFixture::new();
        let ctx = fixture.context(&commit);

        let signals = UnsignedCommitAnomalyDetector.detect(&ctx, &author_baseline(20, 19));

        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 1.5).abs() < 0.01);
    }

    #[test]
    fn committer_condition_alone() {
        // The author never signs, but the commit claims a committer whose
        // commits are always signed, such as a hosting service's web identity.
        let commit = make_commit_with_emails(10, 5, 1, 14, AUTHOR, WEB);
        let fixture = fixture_with_committer(WEB, 200, 200);
        let ctx = fixture.context(&commit);

        let signals = UnsignedCommitAnomalyDetector.detect(&ctx, &author_baseline(30, 0));

        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 1.5).abs() < 0.01);
        assert!(signals[0].value.contains("committer=noreply@github.com"));
    }

    #[test]
    fn a_copy_is_judged_by_its_committer_alone() {
        // The author signs everything. Whoever cherry-picked this never signs.
        const PICKER: &str = "picker@example.com";
        let commit = make_commit_with_emails(10, 5, 1, 14, AUTHOR, PICKER);
        let fixture = fixture_with_committer(PICKER, 30, 0);
        let mut ctx = fixture.context(&commit);
        let author = author_baseline(50, 50);

        assert_eq!(UnsignedCommitAnomalyDetector.detect(&ctx, &author).len(), 1);

        ctx.is_copy = true;
        assert!(
            UnsignedCommitAnomalyDetector
                .detect(&ctx, &author)
                .is_empty()
        );

        // A copy made by someone who does sign is still worth a look.
        let fixture = fixture_with_committer(PICKER, 30, 30);
        let mut ctx = fixture.context(&commit);
        ctx.is_copy = true;
        let signals = UnsignedCommitAnomalyDetector.detect(&ctx, &author);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 1.5).abs() < 0.01);
    }

    #[test]
    fn requires_minimum_history() {
        // 4 of 4 signed is not enough history to call it a habit.
        let commit = make_commit_with_emails(10, 5, 1, 14, AUTHOR, AUTHOR);
        let fixture = fixture_with_committer(AUTHOR, 4, 4);
        let ctx = fixture.context(&commit);

        let signals = UnsignedCommitAnomalyDetector.detect(&ctx, &author_baseline(4, 4));
        assert!(signals.is_empty());
    }

    #[test]
    fn rate_below_threshold_is_quiet() {
        // 7 of 10 signed: this identity often commits unsigned.
        let commit = make_commit_with_emails(10, 5, 1, 14, AUTHOR, AUTHOR);
        let fixture = fixture_with_committer(AUTHOR, 10, 7);
        let ctx = fixture.context(&commit);

        let signals = UnsignedCommitAnomalyDetector.detect(&ctx, &author_baseline(10, 7));
        assert!(signals.is_empty());
    }
}
