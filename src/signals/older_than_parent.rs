//! Commits dated before their own parent.

use crate::baseline::{ActorBaseline, parse_timestamp};
use crate::report::Signal;

use super::{CommitContext, SignalDetector, SignalKind};

/// How far before its parent a commit may be dated before it is worth a look.
/// A day covers clocks that are wrong and timezones that are mislabelled.
pub const OLDER_THAN_PARENT_TOLERANCE_SECS: i64 = 86_400;
/// From this many days the weight is higher: nobody's clock is a month slow.
pub const LONG_BACKDATE_DAYS: f64 = 30.0;

/// Detects a commit whose committer date is earlier than its parent's.
///
/// A commit is made after the commit it builds on, so its date should be the
/// later one. The exception is a commit whose date was set by hand or copied
/// from somewhere else. Attacks that rewrite history do this to look old:
/// they copy the dates of a real commit onto a new one and attach it to the
/// current tip.
///
/// Ordinary tools can do it too (`git rebase --committer-date-is-author-date`),
/// so this is a lead, not a verdict.
pub struct CommitOlderThanParentDetector;

impl SignalDetector for CommitOlderThanParentDetector {
    fn name(&self) -> &'static str {
        "commit_older_than_parent"
    }

    fn description(&self) -> &'static str {
        "Detect commits dated more than a day before their own parent"
    }

    fn kind(&self) -> SignalKind {
        SignalKind::Dates
    }

    fn applies_to_copies(&self) -> bool {
        true
    }

    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        let Some(parent_ts) = ctx.commit.newest_parent_committer_ts else {
            return vec![];
        };
        let Some(own_ts) = parse_timestamp(&ctx.commit.committer_time) else {
            return vec![];
        };

        let behind_secs = parent_ts - own_ts;
        if behind_secs <= OLDER_THAN_PARENT_TOLERANCE_SECS {
            return vec![];
        }
        let days = behind_secs as f64 / 86_400.0;
        let weight = if days >= LONG_BACKDATE_DAYS { 2.5 } else { 1.5 };

        vec![Signal {
            signal_type: "commit_older_than_parent".to_string(),
            value: format!("days_before_parent={days:.1}"),
            weight,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_helpers::{TestFixture, make_baseline_with_commits, make_commit};

    /// 2024-01-01T14:00:00Z, the committer time `make_commit(.., 14)` uses.
    const COMMIT_TS: i64 = 1_704_117_600;

    fn signals_for(parent_ts: Option<i64>) -> Vec<Signal> {
        let mut commit = make_commit(10, 5, 1, 14);
        commit.newest_parent_committer_ts = parent_ts;
        let fixture = TestFixture::new();
        let ctx = fixture.context(&commit);
        CommitOlderThanParentDetector.detect(&ctx, &make_baseline_with_commits(10, 14))
    }

    #[test]
    fn a_commit_after_its_parent_is_normal() {
        assert!(signals_for(Some(COMMIT_TS - 3_600)).is_empty());
    }

    #[test]
    fn a_few_hours_before_the_parent_is_within_tolerance() {
        assert!(signals_for(Some(COMMIT_TS + 6 * 3_600)).is_empty());
    }

    #[test]
    fn days_before_the_parent_is_flagged() {
        let signals = signals_for(Some(COMMIT_TS + 5 * 86_400));
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].signal_type, "commit_older_than_parent");
        assert_eq!(signals[0].value, "days_before_parent=5.0");
        assert_eq!(signals[0].weight, 1.5);
    }

    #[test]
    fn months_before_the_parent_weighs_more() {
        let signals = signals_for(Some(COMMIT_TS + 400 * 86_400));
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].weight, 2.5);
    }

    #[test]
    fn a_root_commit_has_no_parent_to_compare_with() {
        assert!(signals_for(None).is_empty());
    }
}
