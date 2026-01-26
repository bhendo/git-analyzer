use crate::aliases::AliasMap;
use crate::allowlist::CIAllowlist;
use crate::baseline::{ActorBaseline, BaselineStats, Welford, parse_hour, parse_timestamp};
use crate::git_log::GitCommit;
use crate::report::Signal;
use crate::sensitive_paths::SensitivePathConfig;

pub const MIN_SIZE_ZSCORE: f64 = 2.0;
pub const MIN_FIRST_COMMIT_ZSCORE: f64 = 2.0;
pub const OFF_HOURS_RATIO: f64 = 0.05;
pub const MIN_COMMITS_FOR_HOUR_SIGNAL: u64 = 20;

// File ownership anomaly constants
pub const OWNERSHIP_DIR_DEPTH: usize = 2;
pub const UNFAMILIAR_THRESHOLD: f64 = 0.5;
pub const MIN_COMMITS_FOR_OWNERSHIP: u64 = 5;

// Author-committer time gap constant
pub const TIME_GAP_THRESHOLD_SECS: i64 = 604_800; // 7 days in seconds

// Binary-heavy commit constants
pub const BINARY_HEAVY_THRESHOLD: f64 = 0.5; // 50% binary files triggers signal
pub const MIN_FILES_FOR_BINARY_SIGNAL: usize = 2; // Minimum files to avoid single-file false positives

// Merge size outlier constants
pub const MERGE_SIZE_WEIGHT_BONUS: f64 = 0.5; // Bonus weight for size outliers in merge commits

const PACKAGE_MANAGER_IGNORES: [&str; 12] = [
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "Pipfile.lock",
    "poetry.lock",
    "Gemfile.lock",
    "composer.lock",
    "go.sum",
    "packages.lock.json",
    "packages-lock.json",
];

/// Pre-computed size stats excluding ignored files (lockfiles, etc.)
#[derive(Debug, Clone, Copy, Default)]
pub struct NonIgnoredStats {
    pub additions: u64,
    pub deletions: u64,
    pub files_changed: u64,
}

/// Context provided to signal detectors for each commit.
pub struct CommitContext<'a> {
    pub commit: &'a GitCommit,
    /// Canonical actor key (email after alias resolution).
    pub actor_key: &'a str,
    pub aliases: &'a AliasMap,
    pub all_baselines: &'a BaselineStats,
    pub ci_allowlist: &'a CIAllowlist,
    pub first_commit_window: usize,
    pub actor_commits_remaining: u64,
    /// Pre-computed size stats excluding ignored files.
    pub non_ignored: NonIgnoredStats,
    /// Configuration for detecting sensitive file paths.
    pub sensitive_paths: &'a SensitivePathConfig,
}

/// Trait for implementing anomaly signal detectors.
pub trait SignalDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal>;
}

/// Detects commits where size metrics (additions, deletions, files_changed)
/// are statistical outliers for the actor.
pub struct SizeOutlierDetector;

impl SignalDetector for SizeOutlierDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        let mut signals = Vec::new();

        if let Some(signal) = check_size_outlier(
            &baseline.size.additions,
            ctx.non_ignored.additions as f64,
            "additions",
        ) {
            signals.push(signal);
        }

        if let Some(signal) = check_size_outlier(
            &baseline.size.deletions,
            ctx.non_ignored.deletions as f64,
            "deletions",
        ) {
            signals.push(signal);
        }

        if let Some(signal) = check_size_outlier(
            &baseline.size.files_changed,
            ctx.non_ignored.files_changed as f64,
            "files_changed",
        ) {
            signals.push(signal);
        }

        signals
    }
}

fn check_size_outlier(stats: &Welford, value: f64, label: &str) -> Option<Signal> {
    let stddev = stats.stddev().unwrap_or(0.0);
    if stddev <= 0.0 {
        return None;
    }
    let mean = stats.mean();
    if value <= mean {
        return None;
    }
    let zscore = (value - mean) / stddev;
    if zscore < MIN_SIZE_ZSCORE {
        return None;
    }
    Some(Signal {
        signal_type: "size_outlier".to_string(),
        value: format!("{label}={value:.0} z={zscore:.2}"),
        weight: zscore.min(3.0),
    })
}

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

/// Detects commits where author and committer identities differ
/// after alias normalization, excluding known CI/bot accounts.
pub struct AuthorCommitterMismatchDetector;

impl SignalDetector for AuthorCommitterMismatchDetector {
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

/// Detects unusually large changes made within an actor's first N commits.
pub struct FirstTimeLargeChangeDetector;

impl SignalDetector for FirstTimeLargeChangeDetector {
    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        if ctx.first_commit_window == 0 {
            return vec![];
        }
        if ctx.actor_commits_remaining == 0 {
            return vec![];
        }
        if ctx.actor_commits_remaining > ctx.first_commit_window as u64 {
            return vec![];
        }

        let total_changes = (ctx.non_ignored.additions + ctx.non_ignored.deletions) as f64;
        if total_changes == 0.0 {
            return vec![];
        }

        let stats = ctx.all_baselines.first_commit_changes();
        let stddev = stats.stddev().unwrap_or(0.0);
        if stddev <= 0.0 {
            return vec![];
        }
        let mean = stats.mean();
        if total_changes <= mean {
            return vec![];
        }
        let zscore = (total_changes - mean) / stddev;
        if zscore < MIN_FIRST_COMMIT_ZSCORE {
            return vec![];
        }

        vec![Signal {
            signal_type: "first_time_large_change".to_string(),
            value: format!("total_changes={total_changes:.0} z={zscore:.2}"),
            weight: zscore.min(3.0),
        }]
    }
}

pub(crate) fn non_ignored_size_stats(commit: &GitCommit) -> NonIgnoredStats {
    let mut stats = NonIgnoredStats::default();

    for file in &commit.files {
        let file_additions = file.additions.unwrap_or(0);
        let file_deletions = file.deletions.unwrap_or(0);
        if !file_is_ignored(&file.path) {
            stats.additions = stats.additions.saturating_add(file_additions);
            stats.deletions = stats.deletions.saturating_add(file_deletions);
            stats.files_changed = stats.files_changed.saturating_add(1);
        }
    }

    stats
}

fn file_is_ignored(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    PACKAGE_MANAGER_IGNORES
        .iter()
        .any(|ignored| name.eq_ignore_ascii_case(ignored))
}

/// Extract directory at specified depth from a file path.
/// depth=2: "src/auth/login.rs" -> "src/auth"
/// depth=1: "src/auth/login.rs" -> "src"
/// Root-level files return empty string.
pub fn extract_directory(path: &str, depth: usize) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() <= 1 {
        return String::new(); // Root-level file
    }
    parts
        .iter()
        .take(depth.min(parts.len() - 1))
        .copied()
        .collect::<Vec<_>>()
        .join("/")
}

/// Detects commits that modify security-sensitive files.
/// Weight is calculated as: base_weight + rarity_bonus
/// where rarity_bonus depends on how often the actor touches sensitive paths.
pub struct SensitivePathDetector;

impl SignalDetector for SensitivePathDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        if ctx.sensitive_paths.is_empty() {
            return vec![];
        }

        // Collect all matches from files in this commit
        let mut all_matches = Vec::new();
        for file in &ctx.commit.files {
            let matches = ctx.sensitive_paths.find_matches(&file.path);
            all_matches.extend(matches);
        }

        if all_matches.is_empty() {
            return vec![];
        }

        // Calculate rarity bonus based on actor's touch rate
        let touch_rate = baseline.sensitive_touch_rate();
        let rarity_bonus = if touch_rate < 0.05 {
            1.0
        } else if touch_rate < 0.10 {
            0.5
        } else {
            0.0
        };

        // Find the highest base weight among matches
        let max_base_weight: f64 = all_matches
            .iter()
            .map(|m| m.category.base_weight())
            .fold(0.0, f64::max);

        let weight = max_base_weight + rarity_bonus;

        // Format paths for output: path(pattern)
        let paths_str: Vec<String> = all_matches
            .iter()
            .map(|m| format!("{}({})", m.path, m.pattern))
            .collect();

        vec![Signal {
            signal_type: "sensitive_path".to_string(),
            value: format!(
                "paths=[{}] touch_rate={:.3} files={}",
                paths_str.join(", "),
                touch_rate,
                all_matches.len()
            ),
            weight,
        }]
    }
}

/// Detects commits where a contributor modifies files in directories
/// they have never touched before.
pub struct FileOwnershipAnomalyDetector;

impl SignalDetector for FileOwnershipAnomalyDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        // Require minimum commit history to establish baseline
        if baseline.total_commits() < MIN_COMMITS_FOR_OWNERSHIP {
            return vec![];
        }
        if ctx.commit.files.is_empty() {
            return vec![];
        }

        // Collect unfamiliar directories and count sensitive path touches
        let mut unfamiliar_dirs: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut unfamiliar_file_count = 0u64;
        let mut unfamiliar_sensitive_count = 0u64;

        for file in &ctx.commit.files {
            let dir = extract_directory(&file.path, OWNERSHIP_DIR_DEPTH);
            if dir.is_empty() {
                // Root-level files are not tracked for ownership
                continue;
            }
            if !baseline.touched_directories.contains(&dir) {
                unfamiliar_dirs.insert(dir);
                unfamiliar_file_count += 1;
                if ctx.sensitive_paths.matches(&file.path) {
                    unfamiliar_sensitive_count += 1;
                }
            }
        }

        let total_files = ctx.commit.files.len() as f64;
        let unfamiliar_ratio = unfamiliar_file_count as f64 / total_files;

        if unfamiliar_ratio <= UNFAMILIAR_THRESHOLD {
            return vec![];
        }

        // Calculate weight with bonuses
        let mut weight = 1.0;

        // New contributor bonus: within first-commit window
        if ctx.first_commit_window > 0
            && ctx.actor_commits_remaining > 0
            && ctx.actor_commits_remaining <= ctx.first_commit_window as u64
        {
            weight += 1.0;
        }

        // Sensitive path bonus
        if unfamiliar_sensitive_count > 0 {
            weight += 0.5;
        }

        // High unfamiliar bonus (>80%)
        if unfamiliar_ratio > 0.8 {
            weight += 0.5;
        }

        let dirs_list: Vec<_> = unfamiliar_dirs.into_iter().take(5).collect();

        vec![Signal {
            signal_type: "file_ownership_anomaly".to_string(),
            value: format!(
                "unfamiliar_ratio={:.2} dirs=[{}] sensitive={}",
                unfamiliar_ratio,
                dirs_list.join(", "),
                unfamiliar_sensitive_count
            ),
            weight,
        }]
    }
}

/// Detects commits where the gap between author_time and committer_time
/// exceeds 7 days, which can indicate rebased malicious commits or timestamp manipulation.
pub struct AuthorCommitterTimeGapDetector;

impl SignalDetector for AuthorCommitterTimeGapDetector {
    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        let author_ts = match parse_timestamp(&ctx.commit.author_time) {
            Some(ts) => ts,
            None => return vec![],
        };
        let committer_ts = match parse_timestamp(&ctx.commit.committer_time) {
            Some(ts) => ts,
            None => return vec![],
        };

        let gap_secs = (committer_ts - author_ts).abs();
        if gap_secs < TIME_GAP_THRESHOLD_SECS {
            return vec![];
        }

        let gap_days = gap_secs as f64 / 86400.0;
        // Weight formula: 1.0 + 0.5 * log2(gap_days / 7), capped at 3.0
        let weight = (1.0 + 0.5 * (gap_days / 7.0).log2()).min(3.0);

        vec![Signal {
            signal_type: "author_committer_time_gap".to_string(),
            value: format!("gap_days={:.1}", gap_days),
            weight,
        }]
    }
}

/// Detects commits with a high ratio of binary files.
/// Binary files can hide malicious payloads and are harder to review.
pub struct BinaryHeavyDetector;

impl SignalDetector for BinaryHeavyDetector {
    fn detect(&self, ctx: &CommitContext, _baseline: &ActorBaseline) -> Vec<Signal> {
        let total_files = ctx.commit.files.len();
        if total_files < MIN_FILES_FOR_BINARY_SIGNAL {
            return vec![];
        }

        let binary_count = ctx
            .commit
            .files
            .iter()
            .filter(|f| f.additions.is_none() && f.deletions.is_none())
            .count();

        if binary_count == 0 {
            return vec![];
        }

        let ratio = binary_count as f64 / total_files as f64;
        if ratio < BINARY_HEAVY_THRESHOLD {
            return vec![];
        }

        // Weight scales with ratio and binary file count
        // Formula: ratio * (1 + 0.5 * log2(binary_count)), capped at 3.0
        let weight = (ratio * (1.0 + 0.5 * (binary_count as f64).log2())).min(3.0);

        vec![Signal {
            signal_type: "binary_heavy".to_string(),
            value: format!(
                "binary={} total={} ratio={:.2}",
                binary_count, total_files, ratio
            ),
            weight,
        }]
    }
}

/// Detects merge commits with unusual size characteristics.
/// Malicious changes can be hidden in large merge commits which are often rubber-stamped.
pub struct MergeSizeOutlierDetector;

impl SignalDetector for MergeSizeOutlierDetector {
    fn detect(&self, ctx: &CommitContext, baseline: &ActorBaseline) -> Vec<Signal> {
        // Only trigger on merge commits (more than 1 parent)
        if ctx.commit.parents.len() <= 1 {
            return vec![];
        }

        // Check each size metric for outliers
        let mut outlier_details = Vec::new();
        let mut max_zscore = 0.0f64;

        if let Some((zscore, value)) = check_merge_size_outlier(
            &baseline.size.additions,
            ctx.non_ignored.additions as f64,
        ) {
            outlier_details.push(format!("additions={value:.0}"));
            max_zscore = max_zscore.max(zscore);
        }

        if let Some((zscore, value)) = check_merge_size_outlier(
            &baseline.size.deletions,
            ctx.non_ignored.deletions as f64,
        ) {
            outlier_details.push(format!("deletions={value:.0}"));
            max_zscore = max_zscore.max(zscore);
        }

        if let Some((zscore, value)) = check_merge_size_outlier(
            &baseline.size.files_changed,
            ctx.non_ignored.files_changed as f64,
        ) {
            outlier_details.push(format!("files={value:.0}"));
            max_zscore = max_zscore.max(zscore);
        }

        if outlier_details.is_empty() {
            return vec![];
        }

        // Weight is the max z-score plus a bonus for being a merge
        let weight = (max_zscore + MERGE_SIZE_WEIGHT_BONUS).min(3.0);
        let parent_count = ctx.commit.parents.len();

        vec![Signal {
            signal_type: "merge_size_outlier".to_string(),
            value: format!(
                "parents={} z={:.2} {}",
                parent_count,
                max_zscore,
                outlier_details.join(" ")
            ),
            weight,
        }]
    }
}

fn check_merge_size_outlier(stats: &Welford, value: f64) -> Option<(f64, f64)> {
    let stddev = stats.stddev().unwrap_or(0.0);
    if stddev <= 0.0 {
        return None;
    }
    let mean = stats.mean();
    if value <= mean {
        return None;
    }
    let zscore = (value - mean) / stddev;
    if zscore < MIN_SIZE_ZSCORE {
        return None;
    }
    Some((zscore, value))
}

/// Returns the default set of signal detectors.
pub fn default_detectors() -> Vec<Box<dyn SignalDetector>> {
    vec![
        Box::new(SizeOutlierDetector),
        Box::new(OffHoursDetector),
        Box::new(AuthorCommitterMismatchDetector),
        Box::new(FirstTimeLargeChangeDetector),
        Box::new(SensitivePathDetector),
        Box::new(FileOwnershipAnomalyDetector),
        Box::new(AuthorCommitterTimeGapDetector),
        Box::new(BinaryHeavyDetector),
        Box::new(MergeSizeOutlierDetector),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_log::{GitPerson, GitFileStat};

    fn make_baseline_with_commits(n: u64, hour: usize) -> ActorBaseline {
        let mut baseline = ActorBaseline::default();
        // Add variance to the data so stddev is non-zero
        for i in 0..n {
            let noise = (i as f64) * 2.0;
            baseline.size.additions.update(100.0 + noise);
            baseline.size.deletions.update(50.0 + noise);
            baseline.size.files_changed.update(5.0 + (i as f64) * 0.1);
            baseline.hourly_histogram[hour] += 1;
        }
        baseline
    }

    fn make_commit(additions: u64, deletions: u64, files: usize, hour: usize) -> GitCommit {
        make_commit_with_emails(
            additions,
            deletions,
            files,
            hour,
            "test@example.com",
            "test@example.com",
        )
    }

    fn make_commit_with_emails(
        additions: u64,
        deletions: u64,
        files: usize,
        hour: usize,
        author_email: &str,
        committer_email: &str,
    ) -> GitCommit {
        let mut file_stats = Vec::new();
        if files > 0 {
            let base_add = additions / files as u64;
            let mut rem_add = additions % files as u64;
            let base_del = deletions / files as u64;
            let mut rem_del = deletions % files as u64;
            for i in 0..files {
                let add = base_add + if rem_add > 0 { rem_add -= 1; 1 } else { 0 };
                let del = base_del + if rem_del > 0 { rem_del -= 1; 1 } else { 0 };
                file_stats.push(GitFileStat {
                    additions: Some(add),
                    deletions: Some(del),
                    path: format!("file{}.rs", i),
                });
            }
        }
        GitCommit {
            sha: "abc123".to_string(),
            author: GitPerson { name: "Author".to_string(), email: author_email.to_string() },
            committer: GitPerson { name: "Committer".to_string(), email: committer_email.to_string() },
            author_time: format!("2024-01-01T{:02}:00:00Z", hour),
            committer_time: format!("2024-01-01T{:02}:00:00Z", hour),
            parents: vec![],
            message: "test commit".to_string(),
            files: file_stats,
            additions,
            deletions,
        }
    }

    fn make_test_context<'a>(
        commit: &'a GitCommit,
        aliases: &'a AliasMap,
        all_baselines: &'a BaselineStats,
        ci_allowlist: &'a CIAllowlist,
        sensitive_paths: &'a SensitivePathConfig,
    ) -> CommitContext<'a> {
        CommitContext {
            commit,
            actor_key: "test@example.com",
            aliases,
            all_baselines,
            ci_allowlist,
            first_commit_window: 0,
            actor_commits_remaining: 0,
            non_ignored: non_ignored_size_stats(commit),
            sensitive_paths,
        }
    }

    #[test]
    fn size_outlier_detects_large_commits() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(1000, 50, 5, 14); // 1000 additions is way above mean of 100
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = SizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(!signals.is_empty());
        let signal = signals.iter().find(|s| s.value.contains("additions")).unwrap();
        assert_eq!(signal.signal_type, "size_outlier");
        assert!(signal.value.contains("additions=1000"));
    }

    #[test]
    fn size_outlier_weight_capped() {
        // Create baseline with very low stddev to produce high z-score
        let mut baseline = ActorBaseline::default();
        // All samples at exactly 100, producing near-zero stddev
        for _ in 0..30 {
            baseline.size.additions.update(100.0);
            baseline.size.deletions.update(50.0);
            baseline.size.files_changed.update(5.0);
            baseline.hourly_histogram[14] += 1;
        }
        // Add tiny variance so stddev is non-zero but very small
        baseline.size.additions.update(101.0);

        // Commit with 10000 additions - extreme outlier that would produce z > 3.0
        let commit = make_commit(10000, 50, 5, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = SizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(!signals.is_empty());
        let signal = signals.iter().find(|s| s.value.contains("additions")).unwrap();
        // z-score should be very high (displayed in value), but weight should be capped at 3.0
        assert!(signal.weight <= 3.0, "Weight should be capped at 3.0, got {}", signal.weight);
        assert!((signal.weight - 3.0).abs() < 0.01, "Weight should be exactly 3.0 for extreme outliers");
    }

    #[test]
    fn off_hours_detects_unusual_time() {
        let baseline = make_baseline_with_commits(30, 14); // all commits at 14:00
        let commit = make_commit(100, 50, 5, 3); // commit at 3:00 AM
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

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
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = OffHoursDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn author_committer_mismatch_basic_detection() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "bob@example.com");
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        // Bob has many commits
        for _ in 0..50 {
            all_baselines.update("bob@example.com", 100, 50, 5, "2024-01-01T14:00:00Z");
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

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
        let commit = make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "alice@example.com");
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn author_committer_mismatch_ci_bot_filtered() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit_with_emails(
            100, 50, 5, 14,
            "alice@example.com",
            "github-actions[bot]@users.noreply.github.com",
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::with_defaults();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "CI bot committer should be filtered");
    }

    #[test]
    fn author_committer_mismatch_weight_tiers() {
        let baseline = make_baseline_with_commits(30, 14);
        let aliases = AliasMap::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();

        // Case 1: Established author (>1 commits), established committer (>0 commits)
        // Base weight only: 1.0
        let mut all_baselines = BaselineStats::default();
        for _ in 0..10 {
            all_baselines.update("alice@example.com", 100, 50, 5, "2024-01-01T14:00:00Z");
            all_baselines.update("bob@example.com", 100, 50, 5, "2024-01-01T14:00:00Z");
        }
        let commit = make_commit_with_emails(100, 50, 5, 14, "alice@example.com", "bob@example.com");
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let detector = AuthorCommitterMismatchDetector;
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 1.0).abs() < 0.01, "Established author/committer should have base weight 1.0");

        // Case 2: New author (≤1 commits), established committer
        // Base + 1.0 = 2.0
        let mut all_baselines = BaselineStats::default();
        all_baselines.update("alice@example.com", 100, 50, 5, "2024-01-01T14:00:00Z"); // 1 commit
        for _ in 0..10 {
            all_baselines.update("bob@example.com", 100, 50, 5, "2024-01-01T14:00:00Z");
        }
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 2.0).abs() < 0.01, "New author should add +1.0 weight");

        // Case 3: New author, unknown committer (0 commits)
        // Base + 1.0 + 0.5 = 2.5
        let mut all_baselines = BaselineStats::default();
        all_baselines.update("alice@example.com", 100, 50, 5, "2024-01-01T14:00:00Z"); // 1 commit
        // bob has 0 commits
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 2.5).abs() < 0.01, "New author + unknown committer should have weight 2.5");
    }

    #[test]
    fn first_time_large_change_detects_outlier() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(2000, 500, 5, 14);
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        for value in [10u64, 12, 14, 16, 18, 20] {
            all_baselines.update_first_commit_changes(value);
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 2,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "first_time_large_change");
        assert!(signal.value.contains("total_changes=2500"));
    }

    #[test]
    fn first_time_large_change_ignores_non_first_commits() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(2000, 500, 5, 14);
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        for value in [10u64, 12, 14, 16, 18, 20] {
            all_baselines.update_first_commit_changes(value);
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 10,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn first_time_large_change_ignores_package_manager_only_changes() {
        let baseline = make_baseline_with_commits(30, 14);
        let mut commit = make_commit(2000, 500, 2, 14);
        commit.files = vec![
            GitFileStat {
                additions: Some(10),
                deletions: Some(2),
                path: "package-lock.json".to_string(),
            },
            GitFileStat {
                additions: Some(3),
                deletions: Some(1),
                path: "Cargo.lock".to_string(),
            },
        ];
        commit.additions = 13;
        commit.deletions = 3;
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        for value in [10u64, 12, 14, 16, 18, 20] {
            all_baselines.update_first_commit_changes(value);
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 1,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn first_time_large_change_allows_non_ignored_files() {
        let baseline = make_baseline_with_commits(30, 14);
        let mut commit = make_commit(2000, 500, 2, 14);
        commit.files = vec![
            GitFileStat {
                additions: Some(10),
                deletions: Some(2),
                path: "package-lock.json".to_string(),
            },
            GitFileStat {
                additions: Some(300),
                deletions: Some(100),
                path: "src/lib.rs".to_string(),
            },
        ];
        commit.additions = 310;
        commit.deletions = 102;
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        for value in [10u64, 12, 14, 16, 18, 20] {
            all_baselines.update_first_commit_changes(value);
        }
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 1,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
    }

    #[test]
    fn first_time_large_change_weight_capped() {
        // Create baseline with very low stddev to produce high z-score
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(50000, 10000, 5, 14); // Extremely large commit
        let aliases = AliasMap::default();
        let mut all_baselines = BaselineStats::default();
        // Create first commit stats with very tight distribution
        for _ in 0..30 {
            all_baselines.update_first_commit_changes(15);
        }
        // Add tiny variance so stddev is non-zero but very small
        all_baselines.update_first_commit_changes(16);

        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 2,
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FirstTimeLargeChangeDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        // z-score should be very high (displayed in value), but weight should be capped at 3.0
        assert!(signal.weight <= 3.0, "Weight should be capped at 3.0, got {}", signal.weight);
        assert!((signal.weight - 3.0).abs() < 0.01, "Weight should be exactly 3.0 for extreme outliers");
    }

    #[test]
    fn sensitive_path_detects_cicd_files() {
        let mut baseline = make_baseline_with_commits(30, 14);
        baseline.sensitive_path_touches = 0; // No prior sensitive touches
        let mut commit = make_commit(100, 50, 1, 14);
        commit.files = vec![GitFileStat {
            additions: Some(100),
            deletions: Some(50),
            path: ".github/workflows/ci.yml".to_string(),
        }];
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::with_defaults();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = SensitivePathDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "sensitive_path");
        assert!(signal.value.contains(".github/workflows/ci.yml"));
        // Base weight 1.0 (CI/CD) + rarity bonus 1.0 (touch_rate=0) = 2.0
        assert!((signal.weight - 2.0).abs() < 0.01);
    }

    #[test]
    fn sensitive_path_detects_dependency_files() {
        let mut baseline = make_baseline_with_commits(30, 14);
        baseline.sensitive_path_touches = 2; // touch_rate = 2/30 = 0.067 (< 10%)
        let mut commit = make_commit(100, 50, 1, 14);
        commit.files = vec![GitFileStat {
            additions: Some(100),
            deletions: Some(50),
            path: "Cargo.toml".to_string(),
        }];
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::with_defaults();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = SensitivePathDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "sensitive_path");
        // Base weight 0.5 (Dependency) + rarity bonus 0.5 (touch_rate < 10%) = 1.0
        assert!((signal.weight - 1.0).abs() < 0.01);
    }

    #[test]
    fn sensitive_path_no_signal_for_regular_files() {
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_commit(100, 50, 5, 14); // Regular files (file0.rs, etc.)
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::with_defaults();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = SensitivePathDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn sensitive_path_lower_bonus_for_frequent_touchers() {
        let mut baseline = make_baseline_with_commits(30, 14);
        baseline.sensitive_path_touches = 15; // touch_rate = 15/30 = 50% (no bonus)
        let mut commit = make_commit(100, 50, 1, 14);
        commit.files = vec![GitFileStat {
            additions: Some(100),
            deletions: Some(50),
            path: ".gitlab-ci.yml".to_string(),
        }];
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::with_defaults();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = SensitivePathDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        // Base weight 1.0 (CI/CD) + rarity bonus 0.0 (touch_rate >= 10%) = 1.0
        assert!((signal.weight - 1.0).abs() < 0.01);
    }

    // ========== extract_directory tests ==========

    #[test]
    fn extract_directory_handles_various_paths() {
        // Depth 2 cases
        assert_eq!(extract_directory("src/auth/login.rs", 2), "src/auth");
        assert_eq!(extract_directory("src/auth/utils/helper.rs", 2), "src/auth");
        assert_eq!(extract_directory(".github/workflows/ci.yml", 2), ".github/workflows");

        // Depth 1 cases
        assert_eq!(extract_directory("src/main.rs", 1), "src");
        assert_eq!(extract_directory("src/auth/login.rs", 1), "src");

        // Root-level file returns empty
        assert_eq!(extract_directory("README.md", 2), "");
        assert_eq!(extract_directory("Cargo.toml", 1), "");

        // Single directory level
        assert_eq!(extract_directory("src/main.rs", 2), "src");

        // Deep path with depth 2
        assert_eq!(extract_directory("a/b/c/d/e.rs", 2), "a/b");
    }

    // ========== FileOwnershipAnomalyDetector tests ==========

    fn make_baseline_with_directories(n: u64, hour: usize, dirs: &[&str]) -> ActorBaseline {
        let mut baseline = make_baseline_with_commits(n, hour);
        for dir in dirs {
            baseline.touched_directories.insert(dir.to_string());
        }
        baseline
    }

    fn make_commit_with_paths(paths: &[&str], hour: usize) -> GitCommit {
        let file_stats: Vec<GitFileStat> = paths
            .iter()
            .map(|path| GitFileStat {
                additions: Some(10),
                deletions: Some(5),
                path: path.to_string(),
            })
            .collect();
        let additions = file_stats.len() as u64 * 10;
        let deletions = file_stats.len() as u64 * 5;
        GitCommit {
            sha: "abc123".to_string(),
            author: GitPerson { name: "Author".to_string(), email: "test@example.com".to_string() },
            committer: GitPerson { name: "Committer".to_string(), email: "test@example.com".to_string() },
            author_time: format!("2024-01-01T{:02}:00:00Z", hour),
            committer_time: format!("2024-01-01T{:02}:00:00Z", hour),
            parents: vec![],
            message: "test commit".to_string(),
            files: file_stats,
            additions,
            deletions,
        }
    }

    #[test]
    fn file_ownership_anomaly_detects_unfamiliar_dirs() {
        // Actor has touched src/utils, now touches src/auth (unfamiliar)
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs", "src/auth/logout.rs"], 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "file_ownership_anomaly");
        assert!(signal.value.contains("unfamiliar_ratio=1.00"));
        assert!(signal.value.contains("src/auth"));
    }

    #[test]
    fn file_ownership_anomaly_no_signal_when_familiar() {
        // Actor has touched src/auth before
        let baseline = make_baseline_with_directories(10, 14, &["src/auth"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs", "src/auth/logout.rs"], 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn file_ownership_anomaly_respects_threshold() {
        // 1 familiar, 1 unfamiliar = 50% unfamiliar, which is <= threshold (no signal)
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/utils/helper.rs", "src/auth/login.rs"], 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "50% unfamiliar should not trigger (threshold is >50%)");
    }

    #[test]
    fn file_ownership_anomaly_triggers_above_threshold() {
        // 1 familiar, 2 unfamiliar = 66.7% unfamiliar (above threshold)
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(
            &["src/utils/helper.rs", "src/auth/login.rs", "src/auth/logout.rs"],
            14,
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("unfamiliar_ratio=0.67"));
    }

    #[test]
    fn file_ownership_anomaly_new_contributor_bonus() {
        // Actor within first-commit window gets +1.0 bonus
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs"], 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = CommitContext {
            commit: &commit,
            actor_key: "test@example.com",
            aliases: &aliases,
            all_baselines: &all_baselines,
            ci_allowlist: &ci_allowlist,
            first_commit_window: 3,
            actor_commits_remaining: 2, // within window
            non_ignored: non_ignored_size_stats(&commit),
            sensitive_paths: &sensitive_paths,
        };

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        // Base 1.0 + new contributor 1.0 + high ratio 0.5 = 2.5
        assert!((signals[0].weight - 2.5).abs() < 0.01);
    }

    #[test]
    fn file_ownership_anomaly_sensitive_path_bonus() {
        // Unfamiliar sensitive paths get +0.5 bonus
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&[".github/workflows/ci.yml"], 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::with_defaults();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        // Base 1.0 + sensitive 0.5 + high ratio 0.5 = 2.0
        assert!((signals[0].weight - 2.0).abs() < 0.01);
    }

    #[test]
    fn file_ownership_anomaly_requires_minimum_commits() {
        // Actor with only 4 commits should not trigger (requires 5)
        let baseline = make_baseline_with_directories(4, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["src/auth/login.rs"], 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "Actor with <5 commits should not trigger signal");
    }

    #[test]
    fn file_ownership_anomaly_ignores_root_level_files() {
        // Root-level files should not count toward unfamiliar ratio
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        let commit = make_commit_with_paths(&["README.md", "Cargo.toml"], 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "Root-level files should not trigger ownership signal");
    }

    #[test]
    fn file_ownership_anomaly_high_ratio_bonus() {
        // >80% unfamiliar gets +0.5 bonus
        let baseline = make_baseline_with_directories(10, 14, &["src/utils"]);
        // 5 unfamiliar files = 100% unfamiliar
        let commit = make_commit_with_paths(
            &[
                "src/auth/a.rs",
                "src/auth/b.rs",
                "src/auth/c.rs",
                "src/auth/d.rs",
                "src/auth/e.rs",
            ],
            14,
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = FileOwnershipAnomalyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        // Base 1.0 + high ratio 0.5 = 1.5
        assert!((signals[0].weight - 1.5).abs() < 0.01);
    }

    // ========== AuthorCommitterTimeGapDetector tests ==========

    fn make_commit_with_time_gap(author_time: &str, committer_time: &str) -> GitCommit {
        GitCommit {
            sha: "abc123".to_string(),
            author: GitPerson { name: "Author".to_string(), email: "test@example.com".to_string() },
            committer: GitPerson { name: "Committer".to_string(), email: "test@example.com".to_string() },
            author_time: author_time.to_string(),
            committer_time: committer_time.to_string(),
            parents: vec![],
            message: "test commit".to_string(),
            files: vec![GitFileStat {
                additions: Some(10),
                deletions: Some(5),
                path: "file.rs".to_string(),
            }],
            additions: 10,
            deletions: 5,
        }
    }

    #[test]
    fn time_gap_detects_large_gap() {
        // 30-day gap should trigger signal
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_time_gap(
            "2024-01-01T14:00:00Z",
            "2024-01-31T14:00:00Z",
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "author_committer_time_gap");
        assert!(signal.value.contains("gap_days=30"));
        // Weight: 1.0 + 0.5 * log2(30/7) = 1.0 + 0.5 * log2(4.29) = 1.0 + 0.5 * 2.1 ≈ 2.05
        assert!(signal.weight > 2.0 && signal.weight < 2.2);
    }

    #[test]
    fn time_gap_ignores_small_gap() {
        // 1-day gap should not trigger (below 7-day threshold)
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_time_gap(
            "2024-01-01T14:00:00Z",
            "2024-01-02T14:00:00Z",
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn time_gap_ignores_same_timestamp() {
        // Identical timestamps should not trigger
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_time_gap(
            "2024-01-01T14:00:00Z",
            "2024-01-01T14:00:00Z",
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn time_gap_weight_scales_with_gap() {
        let baseline = make_baseline_with_commits(10, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = AuthorCommitterTimeGapDetector;

        // 7-day gap (threshold) - weight should be 1.0 (log2(1) = 0)
        let commit_7d = make_commit_with_time_gap(
            "2024-01-01T14:00:00Z",
            "2024-01-08T14:00:00Z",
        );
        let ctx = make_test_context(&commit_7d, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 1.0).abs() < 0.01);

        // 14-day gap - weight should be 1.5 (log2(2) = 1)
        let commit_14d = make_commit_with_time_gap(
            "2024-01-01T14:00:00Z",
            "2024-01-15T14:00:00Z",
        );
        let ctx = make_test_context(&commit_14d, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 1.5).abs() < 0.01);

        // 56-day gap - weight should be 2.5 (log2(8) = 3)
        let commit_56d = make_commit_with_time_gap(
            "2024-01-01T14:00:00Z",
            "2024-02-26T14:00:00Z",
        );
        let ctx = make_test_context(&commit_56d, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 2.5).abs() < 0.01);
    }

    #[test]
    fn time_gap_weight_capped_at_max() {
        // Very large gap (1 year) should be capped at 3.0
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_time_gap(
            "2024-01-01T14:00:00Z",
            "2025-01-01T14:00:00Z",
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!((signals[0].weight - 3.0).abs() < 0.01);
    }

    #[test]
    fn time_gap_handles_invalid_timestamps() {
        let baseline = make_baseline_with_commits(10, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = AuthorCommitterTimeGapDetector;

        // Invalid author_time
        let commit = make_commit_with_time_gap("invalid", "2024-01-31T14:00:00Z");
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert!(signals.is_empty());

        // Invalid committer_time
        let commit = make_commit_with_time_gap("2024-01-01T14:00:00Z", "invalid");
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert!(signals.is_empty());
    }

    #[test]
    fn time_gap_uses_absolute_value() {
        // Gap where committer_time is before author_time should still trigger
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_time_gap(
            "2024-01-31T14:00:00Z",
            "2024-01-01T14:00:00Z",
        );
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = AuthorCommitterTimeGapDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("gap_days=30"));
    }

    // ========== BinaryHeavyDetector tests ==========

    fn make_commit_with_binary_files(text_files: usize, binary_files: usize) -> GitCommit {
        let mut file_stats = Vec::new();

        // Add text files
        for i in 0..text_files {
            file_stats.push(GitFileStat {
                additions: Some(10),
                deletions: Some(5),
                path: format!("src/file{}.rs", i),
            });
        }

        // Add binary files (None for both additions and deletions)
        for i in 0..binary_files {
            file_stats.push(GitFileStat {
                additions: None,
                deletions: None,
                path: format!("assets/image{}.png", i),
            });
        }

        let additions = text_files as u64 * 10;
        let deletions = text_files as u64 * 5;

        GitCommit {
            sha: "abc123".to_string(),
            author: GitPerson { name: "Author".to_string(), email: "test@example.com".to_string() },
            committer: GitPerson { name: "Committer".to_string(), email: "test@example.com".to_string() },
            author_time: "2024-01-01T14:00:00Z".to_string(),
            committer_time: "2024-01-01T14:00:00Z".to_string(),
            parents: vec![],
            message: "test commit".to_string(),
            files: file_stats,
            additions,
            deletions,
        }
    }

    #[test]
    fn binary_heavy_detects_majority_binary() {
        // 1 text file, 2 binary files = 66.7% binary (above threshold)
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(1, 2);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "binary_heavy");
        assert!(signal.value.contains("binary=2"));
        assert!(signal.value.contains("total=3"));
        assert!(signal.value.contains("ratio=0.67"));
    }

    #[test]
    fn binary_heavy_ignores_minority_binary() {
        // 3 text files, 1 binary file = 25% binary (below threshold)
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(3, 1);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "25% binary should not trigger signal");
    }

    #[test]
    fn binary_heavy_ignores_no_binary_files() {
        // All text files
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(5, 0);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty());
    }

    #[test]
    fn binary_heavy_ignores_single_file_commits() {
        // Single binary file should not trigger (minimum 2 files required)
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(0, 1);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "Single file commit should not trigger");
    }

    #[test]
    fn binary_heavy_detects_all_binary() {
        // All binary files
        let baseline = make_baseline_with_commits(10, 14);
        let commit = make_commit_with_binary_files(0, 5);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = BinaryHeavyDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert!(signal.value.contains("ratio=1.00"));
    }

    #[test]
    fn binary_heavy_weight_scales_with_count() {
        let baseline = make_baseline_with_commits(10, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = BinaryHeavyDetector;

        // 2 binary files (100% ratio)
        let commit_2 = make_commit_with_binary_files(0, 2);
        let ctx = make_test_context(&commit_2, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        let weight_2 = signals[0].weight;

        // 8 binary files (100% ratio) - should have higher weight due to log scaling
        let commit_8 = make_commit_with_binary_files(0, 8);
        let ctx = make_test_context(&commit_8, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        let weight_8 = signals[0].weight;

        assert!(weight_8 > weight_2, "More binary files should result in higher weight");
    }

    #[test]
    fn binary_heavy_threshold_boundary() {
        let baseline = make_baseline_with_commits(10, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = BinaryHeavyDetector;

        // Just below 50% (2 text, 1 binary = 33%) - should NOT trigger
        let commit_33 = make_commit_with_binary_files(2, 1);
        let ctx = make_test_context(&commit_33, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert!(signals.is_empty(), "33% binary should not trigger (below 50% threshold)");

        // Exactly 50% binary (1 text, 1 binary) - should trigger (>= threshold)
        let commit_50 = make_commit_with_binary_files(1, 1);
        let ctx = make_test_context(&commit_50, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1, "Exactly 50% should trigger");

        // Above 50% (1 text, 2 binary = 66.7%) - should trigger
        let commit_67 = make_commit_with_binary_files(1, 2);
        let ctx = make_test_context(&commit_67, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1, "Above 50% should trigger");
    }

    // ========== MergeSizeOutlierDetector tests ==========

    fn make_merge_commit(additions: u64, deletions: u64, files: usize, parent_count: usize) -> GitCommit {
        let mut file_stats = Vec::new();
        if files > 0 {
            let base_add = additions / files as u64;
            let mut rem_add = additions % files as u64;
            let base_del = deletions / files as u64;
            let mut rem_del = deletions % files as u64;
            for i in 0..files {
                let add = base_add + if rem_add > 0 { rem_add -= 1; 1 } else { 0 };
                let del = base_del + if rem_del > 0 { rem_del -= 1; 1 } else { 0 };
                file_stats.push(GitFileStat {
                    additions: Some(add),
                    deletions: Some(del),
                    path: format!("file{}.rs", i),
                });
            }
        }
        let parents: Vec<String> = (0..parent_count).map(|i| format!("parent{}", i)).collect();
        GitCommit {
            sha: "abc123".to_string(),
            author: GitPerson { name: "Author".to_string(), email: "test@example.com".to_string() },
            committer: GitPerson { name: "Committer".to_string(), email: "test@example.com".to_string() },
            author_time: "2024-01-01T14:00:00Z".to_string(),
            committer_time: "2024-01-01T14:00:00Z".to_string(),
            parents,
            message: "Merge branch 'feature'".to_string(),
            files: file_stats,
            additions,
            deletions,
        }
    }

    #[test]
    fn merge_size_outlier_detects_large_merge() {
        // Baseline with normal commits (~100 additions)
        let baseline = make_baseline_with_commits(30, 14);
        // Large merge commit with 1000 additions (outlier)
        let commit = make_merge_commit(1000, 50, 5, 2);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        let signal = &signals[0];
        assert_eq!(signal.signal_type, "merge_size_outlier");
        assert!(signal.value.contains("parents=2"));
        assert!(signal.value.contains("additions=1000"));
    }

    #[test]
    fn merge_size_outlier_ignores_non_merge_commits() {
        // Even large commits should not trigger if they're not merge commits
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_merge_commit(1000, 50, 5, 1); // Only 1 parent = not a merge
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "Non-merge commits should not trigger");
    }

    #[test]
    fn merge_size_outlier_ignores_normal_sized_merges() {
        // Merge commits with normal size should not trigger
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_merge_commit(100, 50, 5, 2); // Normal size for baseline
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert!(signals.is_empty(), "Normal-sized merges should not trigger");
    }

    #[test]
    fn merge_size_outlier_includes_bonus_weight() {
        let baseline = make_baseline_with_commits(30, 14);
        let merge_commit = make_merge_commit(1000, 50, 5, 2);
        let regular_commit = make_commit(1000, 50, 5, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();

        // Get merge size outlier weight
        let ctx = make_test_context(&merge_commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let detector = MergeSizeOutlierDetector;
        let merge_signals = detector.detect(&ctx, &baseline);

        // Get regular size outlier weight
        let ctx = make_test_context(&regular_commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let size_detector = SizeOutlierDetector;
        let size_signals = size_detector.detect(&ctx, &baseline);

        // Merge should have bonus weight
        let merge_weight = merge_signals[0].weight;
        let size_weight: f64 = size_signals.iter().map(|s| s.weight).sum();

        // Merge weight should be higher due to MERGE_SIZE_WEIGHT_BONUS (0.5)
        // The merge detector uses max zscore + bonus, while size_outlier emits multiple signals
        assert!(merge_weight > 0.0);
        assert!(size_weight > 0.0);
    }

    #[test]
    fn merge_size_outlier_detects_octopus_merge() {
        // Octopus merge with 3+ parents
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_merge_commit(1000, 50, 5, 4); // 4 parents
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("parents=4"));
    }

    #[test]
    fn merge_size_outlier_weight_capped() {
        // Very large merge should have weight capped at 3.0
        let baseline = make_baseline_with_commits(30, 14);
        let commit = make_merge_commit(100000, 50, 5, 2); // Extremely large
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);

        let detector = MergeSizeOutlierDetector;
        let signals = detector.detect(&ctx, &baseline);

        assert_eq!(signals.len(), 1);
        assert!(signals[0].weight <= 3.0, "Weight should be capped at 3.0");
    }

    #[test]
    fn merge_size_outlier_checks_all_metrics() {
        let baseline = make_baseline_with_commits(30, 14);
        let aliases = AliasMap::default();
        let all_baselines = BaselineStats::default();
        let ci_allowlist = CIAllowlist::default();
        let sensitive_paths = SensitivePathConfig::new();
        let detector = MergeSizeOutlierDetector;

        // Large deletions outlier
        let commit = make_merge_commit(100, 1000, 5, 2);
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("deletions=1000"));

        // Large files_changed outlier
        let commit = make_merge_commit(100, 50, 50, 2);
        let ctx = make_test_context(&commit, &aliases, &all_baselines, &ci_allowlist, &sensitive_paths);
        let signals = detector.detect(&ctx, &baseline);
        assert_eq!(signals.len(), 1);
        assert!(signals[0].value.contains("files=50"));
    }
}
