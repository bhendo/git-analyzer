//! Tags that point at a commit on no branch.

use crate::baseline::ActorBaseline;
use crate::report::Signal;

use super::{CommitContext, SignalDetector, SignalKind};

/// Detects a commit that a tag points at and that no branch contains.
///
/// A release is normally tagged on a commit of some branch. A tag whose
/// commit is on no branch was made, or moved, outside the normal flow. That
/// is how a hijacked tag looks: the attacker creates a commit off to the side
/// and points an existing tag at it, so everyone who installs "v1.2.3" gets
/// the new commit while every branch looks untouched.
///
/// Some projects do this on purpose, tagging release commits that are never
/// merged back, so read it together with the commit's other signals.
///
/// The scan only walks commits that tags alone reach when `--all-branches` is
/// set, or when the checked-out commit is itself such a tag.
pub struct TagOnlyCommitDetector;

impl SignalDetector for TagOnlyCommitDetector {
    fn name(&self) -> &'static str {
        "tag_only_commit"
    }

    fn description(&self) -> &'static str {
        "Detect tags that point at a commit on no branch"
    }

    fn kind(&self) -> SignalKind {
        SignalKind::Refs
    }

    fn applies_to_copies(&self) -> bool {
        true
    }

    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        if ctx.off_branch_tags.is_empty() {
            return vec![];
        }
        vec![Signal {
            signal_type: "tag_only_commit".to_string(),
            value: format!("tags=[{}]", ctx.off_branch_tags.join(", ")),
            weight: 1.5,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_helpers::{TestFixture, make_baseline_with_commits, make_commit};

    #[test]
    fn a_commit_no_tag_singles_out_is_normal() {
        let commit = make_commit(10, 5, 1, 14);
        let fixture = TestFixture::new();
        let ctx = fixture.context(&commit);
        assert!(
            TagOnlyCommitDetector
                .detect(&ctx, &make_baseline_with_commits(10, 14))
                .is_empty()
        );
    }

    #[test]
    fn a_tag_on_no_branch_is_flagged_with_the_tag_names() {
        let commit = make_commit(10, 5, 1, 14);
        let fixture = TestFixture::new();
        let tags = vec!["v1.2.3".to_string(), "v1".to_string()];
        let mut ctx = fixture.context(&commit);
        ctx.off_branch_tags = &tags;
        let signals = TagOnlyCommitDetector.detect(&ctx, &make_baseline_with_commits(10, 14));
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].value, "tags=[v1.2.3, v1]");
        assert_eq!(signals[0].weight, 1.5);
    }
}
