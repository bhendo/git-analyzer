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

    pub fn update(
        &mut self,
        actor: &str,
        additions: u64,
        deletions: u64,
        files_changed: u64,
        author_time: &str,
    ) {
        self.update_size(actor, additions, deletions, files_changed);
        self.update_time(actor, author_time);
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
}
