//! Off-hours commit detection for unusual commit times.

use crate::baseline::{parse_hour, ActorBaseline};
use crate::report::Signal;

use super::{CommitContext, SignalDetector, SignalKind};

pub const OFF_HOURS_RATIO: f64 = 0.05;
pub const MIN_COMMITS_FOR_HOUR_SIGNAL: u64 = 20;

/// Detects commits made during unusual hours for the actor.
pub struct OffHoursDetector;

impl SignalDetector for OffHoursDetector {
    fn name(&self) -> &'static str {
        "off_hours"
    }

    fn description(&self) -> &'static str {
        "Detect commits made during unusual hours for the actor"
    }

    fn kind(&self) -> SignalKind {
        SignalKind::Timing
    }

    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        let hour = match parse_hour(&ctx.commit.author_time) {
            Some(h) => h,
            None => return vec![],
        };
        let total = baseline.total_commits();
        if total < MIN_COMMITS_FOR_HOUR_SIGNAL {
            return vec![];
        }
        let count = baseline.hourly_histogram[hour];
        let ratio = count as f64 / total as f64;
        if ratio > OFF_HOURS_RATIO {
            return vec![];
        }
        let weight = if ratio <= 0.02 { 1.5 } else { 1.0 };
        vec![Signal {
            signal_type: "off_hours".to_string(),
            value: format!("utc_hour={hour} ratio={ratio:.3}"),
            weight,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::test_helpers::{make_baseline_with_commits, make_commit, TestFixture};

    #[test]
    fn off_hours_detects_unusual_time() {
        let baseline = make_baseline_with_commits(30, 14); // all commits at 14:00
        let commit = make_commit(100, 50, 5, 3); // commit at 3:00 AM
        let fixture = TestFixture::new();
        let ctx = fixture.context(&commit);

        let detector = OffHoursDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "off_hours");
        assert!(signal.value.contains("utc_hour=3"));
    }

    #[test]
    fn off_hours_ignores_normal_time() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(100, 50, 5, 14); // commit at usual time
        let fixture = TestFixture::new();
        let ctx = fixture.context(&commit);

        let detector = OffHoursDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }
}
