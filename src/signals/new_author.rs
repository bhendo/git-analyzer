//! New-author context: other evidence on a commit from a recent arrival.

use crate::baseline::{ActorBaseline, parse_timestamp};
use crate::report::Signal;

use super::{CommitContext, SignalDetector, SignalKind};

/// An author counts as new for this long after their first commit.
pub const NEW_AUTHOR_DAYS: f64 = 30.0;
/// Within this many days the signal carries its full weight.
pub const VERY_NEW_AUTHOR_DAYS: f64 = 7.0;

/// Adds weight to a commit that already has a signal when its author first
/// appeared in this history a short time before.
///
/// Being new is not suspicious: most projects see newcomers every week. It
/// matters as context. A dependency edit or an odd-hours commit is a stronger
/// lead from an identity that showed up five days ago than from one with
/// years of history. So this detector only corroborates. It never fires on a
/// commit that has no other signal.
///
/// It corroborates evidence about what a commit changes, where, and when.
/// It does not corroborate identity, signing or date signals. A newcomer has no push
/// access, so their patch is normally committed by someone else, later, and
/// `author_committer_mismatch` already weighs a new author more heavily.
///
/// Authors who were there when the history began are not new: in a project's
/// first month everyone is.
pub struct NewAuthorDetector;

/// The kinds of evidence a new author makes more interesting.
const CORROBORATED: &[SignalKind] = &[
    SignalKind::Size,
    SignalKind::Content,
    SignalKind::Target,
    SignalKind::Location,
    SignalKind::Timing,
    SignalKind::Message,
    SignalKind::Refs,
];

impl SignalDetector for NewAuthorDetector {
    fn name(&self) -> &'static str {
        "new_author"
    }

    fn description(&self) -> &'static str {
        "Add weight to other signals when the author first appeared recently"
    }

    fn kind(&self) -> SignalKind {
        SignalKind::Tenure
    }

    fn corroborates(&self) -> Option<&'static [SignalKind]> {
        Some(CORROBORATED)
    }

    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        let Some(first_seen) = baseline.first_seen.as_deref().and_then(parse_timestamp) else {
            return vec![];
        };
        let Some(now) = parse_timestamp(&ctx.commit.author_time) else {
            return vec![];
        };
        let Some(history_start) = ctx.history_start_ts else {
            return vec![];
        };

        let window_secs = (NEW_AUTHOR_DAYS * 86_400.0) as i64;
        if first_seen - history_start <= window_secs {
            return vec![];
        }

        let days = (now - first_seen) as f64 / 86_400.0;
        if !(0.0..=NEW_AUTHOR_DAYS).contains(&days) {
            return vec![];
        }
        let weight = if days <= VERY_NEW_AUTHOR_DAYS {
            1.0
        } else {
            0.5
        };

        vec![Signal {
            signal_type: "new_author".to_string(),
            value: format!(
                "days_since_first_commit={:.1} earlier_commits={}",
                days,
                ctx.actor_commits_remaining.saturating_sub(1)
            ),
            weight,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_helpers::{TestFixture, make_baseline_with_commits, make_commit};

    const DAY: i64 = 86_400;
    /// 2024-01-01T14:00:00Z, the author time `make_commit(.., 14)` uses.
    const COMMIT_TS: i64 = 1_704_117_600;

    fn signals_for(first_seen: &str, history_start: Option<i64>) -> Vec<Signal> {
        let mut baseline = make_baseline_with_commits(4, 14);
        baseline.first_seen = Some(first_seen.to_string());
        let commit = make_commit(10, 5, 1, 14);
        let fixture = TestFixture::new();
        let mut ctx = fixture.context(&commit);
        ctx.history_start_ts = history_start;
        ctx.actor_commits_remaining = 4;
        NewAuthorDetector.detect(&ctx, &baseline)
    }

    #[test]
    fn an_author_who_appeared_five_days_ago_gets_full_weight() {
        let signals = signals_for("2023-12-27T14:00:00Z", Some(COMMIT_TS - 900 * DAY));
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].weight, 1.0);
        assert_eq!(
            signals[0].value,
            "days_since_first_commit=5.0 earlier_commits=3"
        );
    }

    #[test]
    fn an_author_who_appeared_three_weeks_ago_gets_half_weight() {
        let signals = signals_for("2023-12-11T14:00:00Z", Some(COMMIT_TS - 900 * DAY));
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].weight, 0.5);
    }

    #[test]
    fn an_established_author_is_not_new() {
        let signals = signals_for("2023-06-01T14:00:00Z", Some(COMMIT_TS - 900 * DAY));
        assert!(signals.is_empty());
    }

    #[test]
    fn an_authors_first_commit_counts_as_new() {
        let signals = signals_for("2024-01-01T14:00:00Z", Some(COMMIT_TS - 900 * DAY));
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].weight, 1.0);
    }

    #[test]
    fn founders_are_not_new_in_the_projects_first_month() {
        // The author's first commit came ten days after the history began.
        let signals = signals_for("2023-12-27T14:00:00Z", Some(COMMIT_TS - 15 * DAY));
        assert!(signals.is_empty());
    }

    #[test]
    fn corroborates_what_a_commit_changes_but_not_how_it_arrived() {
        let kinds = NewAuthorDetector.corroborates().expect("corroborates only");
        assert!(kinds.contains(&SignalKind::Target));
        assert!(kinds.contains(&SignalKind::Size));
        assert!(!kinds.contains(&SignalKind::Identity));
        assert!(!kinds.contains(&SignalKind::Signing));
        assert!(!kinds.contains(&SignalKind::Dates));
        assert!(!kinds.contains(&SignalKind::Tenure));
    }
}
