//! Shared test utilities for signal detector tests.

use crate::aliases::AliasMap;
use crate::allowlist::CIAllowlist;
use crate::baseline::{ActorBaseline, BaselineStats};
use crate::git_log::{GitCommit, GitFileStat, GitPerson};
use crate::sensitive_paths::SensitivePathConfig;

use super::{CommitContext, SensitiveHistory, non_ignored_size_stats};

/// A test fixture that holds common test dependencies and provides
/// convenient methods for creating test contexts.
pub struct TestFixture {
    pub aliases: AliasMap,
    pub all_baselines: BaselineStats,
    pub ci_allowlist: CIAllowlist,
    pub sensitive_paths: SensitivePathConfig,
}

impl Default for TestFixture {
    fn default() -> Self {
        Self {
            aliases: AliasMap::default(),
            all_baselines: BaselineStats::default(),
            ci_allowlist: CIAllowlist::default(),
            sensitive_paths: SensitivePathConfig::new(),
        }
    }
}

impl TestFixture {
    /// Create a new test fixture with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a test fixture with default sensitive path patterns loaded.
    pub fn with_sensitive_defaults() -> Self {
        Self {
            sensitive_paths: SensitivePathConfig::with_defaults(),
            ..Self::default()
        }
    }

    /// Create a test fixture with default CI allowlist patterns loaded.
    pub fn with_ci_defaults() -> Self {
        Self {
            ci_allowlist: CIAllowlist::with_defaults(),
            ..Self::default()
        }
    }

    /// Create a commit context from this fixture.
    pub fn context<'a>(&'a self, commit: &'a GitCommit) -> CommitContext<'a> {
        CommitContext {
            commit,
            aliases: &self.aliases,
            all_baselines: &self.all_baselines,
            ci_allowlist: &self.ci_allowlist,
            first_commit_window: 0,
            actor_commits_remaining: 0,
            non_ignored: non_ignored_size_stats(commit),
            sensitive_paths: &self.sensitive_paths,
            sensitive_history: SensitiveHistory::default(),
            history_start_ts: None,
            off_branch_tags: &[],
            is_copy: false,
        }
    }

    /// Create a commit context with a record of earlier sensitive-file edits.
    pub fn context_with_sensitive_history<'a>(
        &'a self,
        commit: &'a GitCommit,
        history: SensitiveHistory,
    ) -> CommitContext<'a> {
        CommitContext {
            sensitive_history: history,
            ..self.context(commit)
        }
    }

    /// Create a commit context with custom first-commit window settings.
    pub fn context_with_window<'a>(
        &'a self,
        commit: &'a GitCommit,
        window: usize,
        remaining: u64,
    ) -> CommitContext<'a> {
        CommitContext {
            first_commit_window: window,
            actor_commits_remaining: remaining,
            ..self.context(commit)
        }
    }
}

/// Distribute additions and deletions evenly across a number of files.
/// Remainders are distributed one per file until exhausted.
pub fn distribute_file_stats(additions: u64, deletions: u64, files: usize) -> Vec<GitFileStat> {
    if files == 0 {
        return Vec::new();
    }

    let base_add = additions / files as u64;
    let mut rem_add = additions % files as u64;
    let base_del = deletions / files as u64;
    let mut rem_del = deletions % files as u64;

    (0..files)
        .map(|i| {
            let add = base_add
                + if rem_add > 0 {
                    rem_add -= 1;
                    1
                } else {
                    0
                };
            let del = base_del
                + if rem_del > 0 {
                    rem_del -= 1;
                    1
                } else {
                    0
                };
            GitFileStat {
                additions: Some(add),
                deletions: Some(del),
                path: format!("file{}.rs", i),
            }
        })
        .collect()
}

pub fn make_baseline_with_commits(n: u64, hour: usize) -> ActorBaseline {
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

pub fn make_commit(additions: u64, deletions: u64, files: usize, hour: usize) -> GitCommit {
    make_commit_with_emails(
        additions,
        deletions,
        files,
        hour,
        "test@example.com",
        "test@example.com",
    )
}

pub fn make_commit_with_emails(
    additions: u64,
    deletions: u64,
    files: usize,
    hour: usize,
    author_email: &str,
    committer_email: &str,
) -> GitCommit {
    let file_stats = distribute_file_stats(additions, deletions, files);
    GitCommit {
        sha: "abc123".to_string(),
        author: GitPerson {
            name: "Author".to_string(),
            email: author_email.to_string(),
        },
        committer: GitPerson {
            name: "Committer".to_string(),
            email: committer_email.to_string(),
        },
        author_time: format!("2024-01-01T{:02}:00:00Z", hour),
        committer_time: format!("2024-01-01T{:02}:00:00Z", hour),
        parents: vec![],
        message: "test commit".to_string(),
        files: file_stats,
        additions,
        deletions,
        ..Default::default()
    }
}

pub fn make_baseline_with_directories(n: u64, hour: usize, dirs: &[&str]) -> ActorBaseline {
    // The listed directories were first touched by an earlier commit, so they
    // are familiar to any commit under test.
    let mut baseline = make_baseline_with_commits(n, hour);
    for dir in dirs {
        baseline
            .dir_first_touch
            .insert(dir.to_string(), "earlier-commit".to_string());
    }
    baseline
}

pub fn make_commit_with_paths(paths: &[&str], hour: usize) -> GitCommit {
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
        author: GitPerson {
            name: "Author".to_string(),
            email: "test@example.com".to_string(),
        },
        committer: GitPerson {
            name: "Committer".to_string(),
            email: "test@example.com".to_string(),
        },
        author_time: format!("2024-01-01T{:02}:00:00Z", hour),
        committer_time: format!("2024-01-01T{:02}:00:00Z", hour),
        parents: vec![],
        message: "test commit".to_string(),
        files: file_stats,
        additions,
        deletions,
        ..Default::default()
    }
}

pub fn make_commit_with_time_gap(author_time: &str, committer_time: &str) -> GitCommit {
    GitCommit {
        sha: "abc123".to_string(),
        author: GitPerson {
            name: "Author".to_string(),
            email: "test@example.com".to_string(),
        },
        committer: GitPerson {
            name: "Committer".to_string(),
            email: "test@example.com".to_string(),
        },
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
        ..Default::default()
    }
}

pub fn make_commit_with_binary_files(text_files: usize, binary_files: usize) -> GitCommit {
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
        author: GitPerson {
            name: "Author".to_string(),
            email: "test@example.com".to_string(),
        },
        committer: GitPerson {
            name: "Committer".to_string(),
            email: "test@example.com".to_string(),
        },
        author_time: "2024-01-01T14:00:00Z".to_string(),
        committer_time: "2024-01-01T14:00:00Z".to_string(),
        parents: vec![],
        message: "test commit".to_string(),
        files: file_stats,
        additions,
        deletions,
        ..Default::default()
    }
}

pub fn make_merge_commit(
    additions: u64,
    deletions: u64,
    files: usize,
    parent_count: usize,
) -> GitCommit {
    let file_stats = distribute_file_stats(additions, deletions, files);
    let parents: Vec<String> = (0..parent_count).map(|i| format!("parent{}", i)).collect();
    GitCommit {
        sha: "abc123".to_string(),
        author: GitPerson {
            name: "Author".to_string(),
            email: "test@example.com".to_string(),
        },
        committer: GitPerson {
            name: "Committer".to_string(),
            email: "test@example.com".to_string(),
        },
        author_time: "2024-01-01T14:00:00Z".to_string(),
        committer_time: "2024-01-01T14:00:00Z".to_string(),
        parents,
        message: "Merge branch 'feature'".to_string(),
        files: file_stats,
        additions,
        deletions,
        ..Default::default()
    }
}
