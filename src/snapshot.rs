use crate::git_log::GitCommit;

/// Lightweight commit representation for buffering during scans.
/// Designed for single-pass scanning (issue #10).
#[allow(dead_code)]
pub struct CommitSnapshot {
    pub sha: String,
    pub actor_key: String,
    pub timestamp: String,
    pub additions: u64,
    pub deletions: u64,
    pub files_count: u64,
    pub message_len: usize,
    pub paths: Vec<String>,
}

impl CommitSnapshot {
    /// Create a snapshot from a GitCommit and resolved actor key.
    #[allow(dead_code)]
    pub fn from_commit(commit: &GitCommit, actor_key: &str) -> Self {
        Self {
            sha: commit.sha.clone(),
            actor_key: actor_key.to_string(),
            timestamp: commit.author_time.clone(),
            additions: commit.additions,
            deletions: commit.deletions,
            files_count: commit.files.len() as u64,
            message_len: commit.message.len(),
            paths: commit.files.iter().map(|f| f.path.clone()).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_log::{GitFileStat, GitPerson};

    #[test]
    fn creates_snapshot_from_commit() {
        let commit = GitCommit {
            sha: "abc123".to_string(),
            author: GitPerson {
                name: "Test".to_string(),
                email: "test@example.com".to_string(),
            },
            committer: GitPerson {
                name: "Test".to_string(),
                email: "test@example.com".to_string(),
            },
            author_time: "2024-01-01T14:00:00Z".to_string(),
            committer_time: "2024-01-01T14:00:00Z".to_string(),
            parents: vec![],
            message: "test commit message".to_string(),
            files: vec![
                GitFileStat {
                    additions: Some(10),
                    deletions: Some(5),
                    path: "src/main.rs".to_string(),
                },
                GitFileStat {
                    additions: Some(20),
                    deletions: Some(3),
                    path: "src/lib.rs".to_string(),
                },
            ],
            additions: 30,
            deletions: 8,
            ..Default::default()
        };

        let snapshot = CommitSnapshot::from_commit(&commit, "test@example.com");

        assert_eq!(snapshot.sha, "abc123");
        assert_eq!(snapshot.actor_key, "test@example.com");
        assert_eq!(snapshot.timestamp, "2024-01-01T14:00:00Z");
        assert_eq!(snapshot.additions, 30);
        assert_eq!(snapshot.deletions, 8);
        assert_eq!(snapshot.files_count, 2);
        assert_eq!(snapshot.message_len, 19);
        assert_eq!(snapshot.paths, vec!["src/main.rs", "src/lib.rs"]);
    }
}
