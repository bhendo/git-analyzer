use chrono::{DateTime, Timelike, Utc};
use std::collections::HashMap;

use crate::sensitive_paths::{CategoryCounts, SensitiveCategory};

#[derive(Debug, Default, Clone)]
pub struct Welford {
    count: u64,
    mean: f64,
    m2: f64,
}

impl Welford {
    pub fn update(&mut self, value: f64) {
        self.count += 1;
        let delta = value - self.mean;
        self.mean += delta / self.count as f64;
        let delta2 = value - self.mean;
        self.m2 += delta * delta2;
    }

    #[allow(dead_code)]
    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn mean(&self) -> f64 {
        self.mean
    }

    pub fn variance(&self) -> Option<f64> {
        if self.count > 1 {
            Some(self.m2 / (self.count as f64 - 1.0))
        } else {
            None
        }
    }

    pub fn stddev(&self) -> Option<f64> {
        self.variance().map(|value| value.sqrt())
    }
}

#[derive(Debug, Default, Clone)]
pub struct SizeStats {
    pub additions: Welford,
    pub deletions: Welford,
    pub files_changed: Welford,
}

#[derive(Debug, Default, Clone)]
pub struct ActorBaseline {
    pub size: SizeStats,
    pub hourly_histogram: [u64; 24],
    /// Commits by this actor that touched a sensitive file, per category.
    pub sensitive_touches: CategoryCounts,
    /// Directory -> SHA of this actor's earliest commit that touched it.
    /// A directory is new to the actor only in that one commit.
    pub dir_first_touch: HashMap<String, String>,
    /// Commits authored by this actor that carry a signature (unverified).
    pub signed_commits: u64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub message_length: Welford,
}

impl ActorBaseline {
    pub fn total_commits(&self) -> u64 {
        self.hourly_histogram.iter().sum()
    }
}

/// How many commits an identity committed, and how many of those were signed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SigningCount {
    pub signed: u64,
    pub total: u64,
}

impl SigningCount {
    pub fn rate(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.signed as f64 / self.total as f64
        }
    }
}

#[derive(Debug, Default)]
pub struct BaselineStats {
    actors: HashMap<String, ActorBaseline>,
    first_commit_changes: Welford,
    /// Signing counts keyed by committer, since the committer is who signs.
    committer_signing: HashMap<String, SigningCount>,
    /// Commits by anyone that touched a sensitive file, per category.
    repo_sensitive_touches: CategoryCounts,
}

impl BaselineStats {
    pub fn update_size(
        &mut self,
        actor: &str,
        additions: u64,
        deletions: u64,
        files_changed: u64,
    ) {
        let baseline = self
            .actors
            .entry(actor.to_string())
            .or_insert_with(ActorBaseline::default);
        baseline.size.additions.update(additions as f64);
        baseline.size.deletions.update(deletions as f64);
        baseline.size.files_changed.update(files_changed as f64);
    }

    pub fn update_time(&mut self, actor: &str, author_time: &str) {
        let baseline = self
            .actors
            .entry(actor.to_string())
            .or_insert_with(ActorBaseline::default);
        if let Some(hour) = parse_hour(author_time) {
            baseline.hourly_histogram[hour] += 1;
        }
    }

    pub fn actor(&self, actor: &str) -> Option<&ActorBaseline> {
        self.actors.get(actor)
    }

    pub fn update_first_commit_changes(&mut self, total_changes: u64) {
        self.first_commit_changes.update(total_changes as f64);
    }

    pub fn first_commit_changes(&self) -> &Welford {
        &self.first_commit_changes
    }

    #[allow(dead_code)]
    pub fn actor_count(&self) -> usize {
        self.actors.len()
    }

    /// Count one commit by `actor` against each sensitive category it touched.
    pub fn update_sensitive_touch(
        &mut self,
        actor: &str,
        touched: &[bool; SensitiveCategory::COUNT],
    ) {
        if !touched.contains(&true) {
            return;
        }
        let baseline = self
            .actors
            .entry(actor.to_string())
            .or_insert_with(ActorBaseline::default);
        for (index, hit) in touched.iter().enumerate() {
            if *hit {
                baseline.sensitive_touches[index] += 1;
                self.repo_sensitive_touches[index] += 1;
            }
        }
    }

    /// Commits in the whole history that touched each sensitive category.
    pub fn repo_sensitive_touches(&self) -> CategoryCounts {
        self.repo_sensitive_touches
    }

    /// Record that `sha` by `actor` touched `dir`.
    ///
    /// Commits arrive newest first, so each call overwrites the previous one
    /// and the value left at the end is the actor's earliest commit in `dir`.
    pub fn update_touched_directory(&mut self, actor: &str, dir: &str, sha: &str) {
        if dir.is_empty() {
            return;
        }
        let baseline = self
            .actors
            .entry(actor.to_string())
            .or_insert_with(ActorBaseline::default);
        match baseline.dir_first_touch.get_mut(dir) {
            Some(existing) => {
                if existing != sha {
                    existing.clear();
                    existing.push_str(sha);
                }
            }
            None => {
                baseline
                    .dir_first_touch
                    .insert(dir.to_string(), sha.to_string());
            }
        }
    }

    /// Record whether a commit was signed, for its author and its committer.
    #[cfg(test)]
    pub fn update_signing(&mut self, actor: &str, committer: &str, signed: bool) {
        if signed {
            let baseline = self
                .actors
                .entry(actor.to_string())
                .or_insert_with(ActorBaseline::default);
            baseline.signed_commits += 1;
        }
        let count = self
            .committer_signing
            .entry(committer.to_string())
            .or_default();
        count.total += 1;
        if signed {
            count.signed += 1;
        }
    }

    /// Count a commit for its committer's signing habits only.
    pub fn update_committer_signing(&mut self, committer: &str, signed: bool) {
        let count = self
            .committer_signing
            .entry(committer.to_string())
            .or_default();
        count.total += 1;
        if signed {
            count.signed += 1;
        }
    }

    /// Replace the signature state counted for one of the actor's commits.
    ///
    /// When a change exists in several copies, the baseline pass first counts
    /// the newest copy and then meets the older ones. The author's signing
    /// habit should reflect the original, so each older copy replaces what
    /// the newer one contributed.
    pub fn replace_author_signature(&mut self, actor: &str, was_signed: bool, is_signed: bool) {
        if was_signed == is_signed {
            return;
        }
        let baseline = self
            .actors
            .entry(actor.to_string())
            .or_insert_with(ActorBaseline::default);
        if is_signed {
            baseline.signed_commits += 1;
        } else {
            baseline.signed_commits = baseline.signed_commits.saturating_sub(1);
        }
    }

    /// Signing counts for commits committed by `committer`.
    pub fn committer_signing(&self, committer: &str) -> SigningCount {
        self.committer_signing
            .get(committer)
            .copied()
            .unwrap_or_default()
    }

    /// Update first_seen and last_seen timestamps for an actor.
    pub fn update_timestamps(&mut self, actor: &str, author_time: &str) {
        let baseline = self
            .actors
            .entry(actor.to_string())
            .or_insert_with(ActorBaseline::default);

        let new_ts = parse_timestamp(author_time);

        match (&baseline.first_seen, &baseline.last_seen, new_ts) {
            (None, None, Some(_)) => {
                baseline.first_seen = Some(author_time.to_string());
                baseline.last_seen = Some(author_time.to_string());
            }
            (Some(first), Some(last), Some(new)) => {
                if let Some(first_ts) = parse_timestamp(first) {
                    if new < first_ts {
                        baseline.first_seen = Some(author_time.to_string());
                    }
                }
                if let Some(last_ts) = parse_timestamp(last) {
                    if new > last_ts {
                        baseline.last_seen = Some(author_time.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    /// Iterate over all actors and their baselines.
    pub fn actors_iter(&self) -> impl Iterator<Item = (&String, &ActorBaseline)> {
        self.actors.iter()
    }

    /// Update message length statistics for an actor.
    pub fn update_message_length(&mut self, actor: &str, length: f64) {
        let baseline = self
            .actors
            .entry(actor.to_string())
            .or_insert_with(ActorBaseline::default);
        baseline.message_length.update(length);
    }
}

/// Hour of day in UTC.
///
/// The offset in a commit timestamp comes from the machine that made the
/// commit, so the local hour says nothing about when the commit happened.
/// UTC keeps one clock for everyone: someone committing as this actor from
/// another timezone, at their own normal hours, lands on unusual UTC hours.
pub(crate) fn parse_hour(value: &str) -> Option<usize> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.with_timezone(&Utc).hour() as usize)
}

/// Parse ISO 8601 timestamp to Unix seconds.
/// Supports formats: 2024-01-01T14:00:00Z, 2024-01-01T14:00:00+00:00
pub fn parse_timestamp(value: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|dt| dt.timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welford_updates_mean_and_count() {
        let mut stats = Welford::default();
        stats.update(2.0);
        stats.update(4.0);
        stats.update(6.0);

        assert_eq!(stats.count(), 3);
        assert!((stats.mean() - 4.0).abs() < 1e-9);
        assert!(stats.variance().unwrap() > 0.0);
    }

    #[test]
    fn parse_hour_from_rfc3339() {
        assert_eq!(parse_hour("2024-07-03T18:20:11Z"), Some(18));
        // Converted to UTC, not the commit's local hour.
        assert_eq!(parse_hour("2024-07-03T03:20:11-07:00"), Some(10));
        assert_eq!(parse_hour("2024-07-03T23:30:00+05:30"), Some(18));
        assert_eq!(parse_hour("2024-07-03T20:00:00-08:00"), Some(4));
        assert_eq!(parse_hour("nope"), None);
    }

    #[test]
    fn first_touch_keeps_the_last_sha_seen() {
        // Commits arrive newest first: c3, c2, c1.
        let mut stats = BaselineStats::default();
        stats.update_touched_directory("a@x", "src/app", "c3");
        stats.update_touched_directory("a@x", "src/lib", "c2");
        stats.update_touched_directory("a@x", "src/app", "c1");
        stats.update_touched_directory("a@x", "", "c1"); // root-level files are not tracked

        let baseline = stats.actor("a@x").unwrap();
        assert_eq!(baseline.dir_first_touch.len(), 2);
        assert_eq!(baseline.dir_first_touch["src/app"], "c1");
        assert_eq!(baseline.dir_first_touch["src/lib"], "c2");
    }

    #[test]
    fn signing_counts_by_author_and_committer() {
        let mut stats = BaselineStats::default();
        stats.update_signing("author@x", "web@host", true);
        stats.update_signing("author@x", "web@host", true);
        stats.update_signing("author@x", "author@x", false);

        assert_eq!(stats.actor("author@x").unwrap().signed_commits, 2);
        assert_eq!(
            stats.committer_signing("web@host"),
            SigningCount { signed: 2, total: 2 }
        );
        assert_eq!(stats.committer_signing("author@x").rate(), 0.0);
        assert_eq!(stats.committer_signing("nobody@x"), SigningCount::default());
    }

    #[test]
    fn parse_timestamp_utc() {
        // 2024-01-01T00:00:00Z should be a known timestamp
        let ts = parse_timestamp("2024-01-01T00:00:00Z").unwrap();
        // 2024-01-01 00:00:00 UTC = 1704067200
        assert_eq!(ts, 1704067200);

        // Test with time
        let ts = parse_timestamp("2024-01-01T14:30:45Z").unwrap();
        assert_eq!(ts, 1704067200 + 14 * 3600 + 30 * 60 + 45);
    }

    #[test]
    fn parse_timestamp_offset() {
        // +05:30 offset should subtract from UTC
        let ts_utc = parse_timestamp("2024-01-01T12:00:00Z").unwrap();
        let ts_offset = parse_timestamp("2024-01-01T17:30:00+05:30").unwrap();
        assert_eq!(ts_utc, ts_offset);

        // -08:00 offset should add to UTC
        let ts_utc = parse_timestamp("2024-01-01T20:00:00Z").unwrap();
        let ts_offset = parse_timestamp("2024-01-01T12:00:00-08:00").unwrap();
        assert_eq!(ts_utc, ts_offset);
    }

    #[test]
    fn parse_timestamp_invalid() {
        assert!(parse_timestamp("nope").is_none());
        assert!(parse_timestamp("2024-01-01").is_none());
        assert!(parse_timestamp("").is_none());
        assert!(parse_timestamp("2024-13-01T00:00:00Z").is_none()); // invalid month
        assert!(parse_timestamp("2024-01-01T25:00:00Z").is_none()); // invalid hour
    }

    #[test]
    fn parse_timestamp_leap_year() {
        // 2024 is a leap year
        let feb28 = parse_timestamp("2024-02-28T00:00:00Z").unwrap();
        let feb29 = parse_timestamp("2024-02-29T00:00:00Z").unwrap();
        let mar01 = parse_timestamp("2024-03-01T00:00:00Z").unwrap();
        assert_eq!(feb29 - feb28, 86400);
        assert_eq!(mar01 - feb29, 86400);

        // 2023 is not a leap year
        let feb28_2023 = parse_timestamp("2023-02-28T00:00:00Z").unwrap();
        let mar01_2023 = parse_timestamp("2023-03-01T00:00:00Z").unwrap();
        assert_eq!(mar01_2023 - feb28_2023, 86400);
    }
}
