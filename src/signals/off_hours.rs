//! Off-hours commit detection for unusual commit times.

use crate::baseline::{parse_hour, ActorBaseline};
use crate::report::Signal;

use super::{CommitContext, SignalDetector};

pub const OFF_HOURS_RATIO: f64 = 0.05;
pub const MIN_COMMITS_FOR_HOUR_SIGNAL: u64 = 20;

/// Detects commits made during unusual hours for the actor.
pub struct OffHoursDetector;

impl SignalDetector for OffHoursDetector {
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
    use crate::aliases::AliasMap;
    use crate::allowlist::CIAllowlist;
    use crate::baseline::BaselineStats;
    use crate::sensitive_paths::SensitivePathConfig;
    use crate::signals::test_helpers::*;

    #[test]
    fn off_hours_detects_unusual_time() {
        let baseline = make_baseline_with_commits(30, 14); // all commits at 14:00
        let commit = make_commit(100, 50, 5, 3); // commit at 3:00 AM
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

        let detector = OffHoursDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }
}
