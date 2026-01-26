use std::collections::{HashMap, HashSet};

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
    pub sensitive_path_touches: u64,
    pub touched_directories: HashSet<String>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub message_length: Welford,
}

impl ActorBaseline {
    pub fn total_commits(&self) -> u64 {
        self.hourly_histogram.iter().sum()
    }

    /// Returns the ratio of commits that touched sensitive paths.
    pub fn sensitive_touch_rate(&self) -> f64 {
        let total = self.total_commits();
        if total == 0 {
            return 0.0;
        }
        self.sensitive_path_touches as f64 / total as f64
    }
}

#[derive(Debug, Default)]
pub struct BaselineStats {
    actors: HashMap<String, ActorBaseline>,
    first_commit_changes: Welford,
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

    /// Increment the sensitive path touch count for an actor.
    pub fn update_sensitive_touch(&mut self, actor: &str) {
        let baseline = self
            .actors
            .entry(actor.to_string())
            .or_insert_with(ActorBaseline::default);
        baseline.sensitive_path_touches += 1;
    }

    /// Track a directory that an actor has touched.
    pub fn update_touched_directory(&mut self, actor: &str, dir: &str) {
        if dir.is_empty() {
            return;
        }
        let baseline = self
            .actors
            .entry(actor.to_string())
            .or_insert_with(ActorBaseline::default);
        baseline.touched_directories.insert(dir.to_string());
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

pub(crate) fn parse_hour(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    let t_pos = bytes.iter().position(|b| *b == b'T')?;
    if t_pos + 2 >= bytes.len() {
        return None;
    }
    let h1 = bytes[t_pos + 1];
    let h2 = bytes[t_pos + 2];
    if !h1.is_ascii_digit() || !h2.is_ascii_digit() {
        return None;
    }
    let hour = (h1 - b'0') * 10 + (h2 - b'0');
    if hour < 24 {
        Some(hour as usize)
    } else {
        None
    }
}

/// Parse a sequence of ASCII digit bytes into a u32.
fn parse_digits(bytes: &[u8]) -> Option<u32> {
    let mut result = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        result = result * 10 + (b - b'0') as u32;
    }
    Some(result)
}

/// Compute days since Unix epoch (1970-01-01) for a given date.
/// Handles leap years correctly.
fn days_since_epoch(year: i64, month: i64, day: i64) -> Option<i64> {
    if month < 1 || month > 12 || day < 1 || day > 31 {
        return None;
    }

    // Days in each month (non-leap year)
    const DAYS_BEFORE_MONTH: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

    let is_leap = |y: i64| -> bool { (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 };

    // Count leap years from 1970 to year-1
    let leap_years = |y: i64| -> i64 {
        if y <= 1970 {
            return 0;
        }
        let y = y - 1;
        let base = 1969;
        (y / 4 - base / 4) - (y / 100 - base / 100) + (y / 400 - base / 400)
    };

    let years_since_epoch = year - 1970;
    let mut days = years_since_epoch * 365 + leap_years(year);
    days += DAYS_BEFORE_MONTH[(month - 1) as usize];
    days += day - 1;

    // Add leap day if after Feb in a leap year
    if month > 2 && is_leap(year) {
        days += 1;
    }

    Some(days)
}

/// Parse ISO 8601 timestamp to Unix seconds.
/// Supports formats: 2024-01-01T14:00:00Z, 2024-01-01T14:00:00+00:00
pub fn parse_timestamp(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() < 19 {
        return None;
    }

    // Validate separators
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }

    // Parse year, month, day, hour, minute, second
    let year = parse_digits(&bytes[0..4])? as i64;
    let month = parse_digits(&bytes[5..7])? as i64;
    let day = parse_digits(&bytes[8..10])? as i64;
    let hour = parse_digits(&bytes[11..13])? as i64;
    let minute = parse_digits(&bytes[14..16])? as i64;
    let second = parse_digits(&bytes[17..19])? as i64;

    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    // Convert to Unix timestamp
    let days = days_since_epoch(year, month, day)?;
    let mut secs = days * 86400 + hour * 3600 + minute * 60 + second;

    // Parse timezone offset if present
    if bytes.len() > 19 {
        if bytes[19] == b'Z' {
            // UTC, no adjustment needed
        } else if bytes[19] == b'+' || bytes[19] == b'-' {
            if bytes.len() < 22 {
                return None;
            }
            let offset_h = parse_digits(&bytes[20..22])? as i64;
            let offset_m = if bytes.len() >= 25 && bytes[22] == b':' {
                parse_digits(&bytes[23..25]).unwrap_or(0) as i64
            } else if bytes.len() >= 24 {
                parse_digits(&bytes[22..24]).unwrap_or(0) as i64
            } else {
                0
            };
            let offset_secs = offset_h * 3600 + offset_m * 60;
            secs = if bytes[19] == b'+' {
                secs - offset_secs
            } else {
                secs + offset_secs
            };
        }
    }

    Some(secs)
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
        assert_eq!(parse_hour("2024-07-03T03:20:11-07:00"), Some(3));
        assert_eq!(parse_hour("nope"), None);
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
