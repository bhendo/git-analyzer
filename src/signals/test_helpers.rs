//! Shared test utilities for signal detector tests.

use crate::aliases::AliasMap;
use crate::allowlist::CIAllowlist;
use crate::baseline::{ActorBaseline, BaselineStats};
use crate::git_log::{GitCommit, GitFileStat, GitPerson};
use crate::sensitive_paths::SensitivePathConfig;

use super::{non_ignored_size_stats, CommitContext};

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
    let mut file_stats = Vec::new();
    if files > 0 {
        let base_add = additions / files as u64;
        let mut rem_add = additions % files as u64;
        let base_del = deletions / files as u64;
        let mut rem_del = deletions % files as u64;
        for i in 0..files {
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
            file_stats.push(GitFileStat {
                additions: Some(add),
                deletions: Some(del),
                path: format!("file{}.rs", i),
            });
        }
    }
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
    }
}

pub fn make_test_context<'a>(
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

pub fn make_baseline_with_directories(n: u64, hour: usize, dirs: &[&str]) -> ActorBaseline {
    let mut baseline = make_baseline_with_commits(n, hour);
    for dir in dirs {
        baseline.touched_directories.insert(dir.to_string());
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
    }
}

pub fn make_merge_commit(
    additions: u64,
    deletions: u64,
    files: usize,
    parent_count: usize,
) -> GitCommit {
    let mut file_stats = Vec::new();
    if files > 0 {
        let base_add = additions / files as u64;
        let mut rem_add = additions % files as u64;
        let base_del = deletions / files as u64;
        let mut rem_del = deletions % files as u64;
        for i in 0..files {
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
    }
}
