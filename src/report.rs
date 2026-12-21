use serde::Serialize;
use std::collections::HashMap;

use crate::signature::SignatureInfo;

#[derive(Serialize)]
pub struct Report {
    pub schema_version: String,
    pub version: String,
    pub generated_at_unix: u64,
    pub repo: String,
    pub scan: ScanConfig,
    pub stats: ScanStats,
    pub suspicious: Vec<SuspiciousCommit>,
    pub actors: Vec<ActorProfile>,
}

#[derive(Serialize)]
pub struct ScanConfig {
    pub since: Option<String>,
    pub until: Option<String>,
    pub top: usize,
    pub threshold: f64,
    pub first_commit_window: usize,
    pub aliases: Option<String>,
    pub sensitive_paths: Option<String>,
    pub output: Option<String>,
    pub actor_top_commits: usize,
    pub actor_ranking: String,
    pub all_branches: bool,
    /// Whether merge commits were scanned for what they themselves introduced.
    pub merge_diff: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub enabled_signals: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub disabled_signals: Vec<String>,
}

#[derive(Serialize)]
pub struct ScanStats {
    pub scanned_commits: u64,
    pub suspicious_count: u64,
    pub actor_count: u64,
    pub suspicious_actor_count: u64,
    /// Commits carrying a signature of any kind. Not verified.
    pub signed_commits: u64,
    /// Diff-stat rows git printed that could not be parsed and were skipped.
    /// Expected to be 0; anything else means some file changes were not seen.
    pub unparsed_numstat_lines: u64,
}

#[derive(Serialize)]
pub struct SuspiciousCommit {
    pub sha: String,
    pub author: Identity,
    pub committer: Identity,
    /// Author timestamp, with the UTC offset the commit recorded.
    pub ts: String,
    /// Committer timestamp, with the UTC offset the commit recorded.
    pub committer_ts: String,
    /// Signature presence, type and claimed key. Not verified.
    pub signature: SignatureInfo,
    pub score: f64,
    pub signals: Vec<Signal>,
    pub summary: CommitSummary,
}

#[derive(Serialize, Clone)]
pub struct Identity {
    pub name: String,
    pub email: String,
}

#[derive(Serialize, Clone)]
pub struct Signal {
    pub signal_type: String,
    pub value: String,
    pub weight: f64,
}

#[derive(Serialize)]
pub struct CommitSummary {
    pub additions: u64,
    pub deletions: u64,
    pub files_changed: u64,
    pub parents: Vec<String>,
    pub message: String,
}

#[derive(Serialize)]
pub struct ActorProfile {
    pub canonical_email: String,
    pub email_aliases: Vec<String>,
    pub total_score: f64,
    pub max_commit_score: f64,
    pub total_commits: u64,
    pub suspicious_commit_count: u64,
    pub first_seen: String,
    pub last_seen: String,
    pub signal_counts: HashMap<String, u64>,
    pub top_commits: Vec<ActorCommitRef>,
}

#[derive(Serialize)]
pub struct ActorCommitRef {
    pub sha: String,
    pub score: f64,
    pub ts: String,
    pub signal_types: Vec<String>,
}
