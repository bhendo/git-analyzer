use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::io::BufReader;

use anyhow::{Context, bail};

use crate::aliases::AliasMap;
use crate::allowlist::CIAllowlist;
use crate::baseline::BaselineStats;
use crate::git_log::{GitCommit, GitLogStream, spawn_git_log};
use crate::report::{Signal, SuspiciousCommit, Identity, CommitSummary};
use crate::sensitive_paths::SensitivePathConfig;
use crate::signals::{SignalDetector, CommitContext, default_detectors, non_ignored_size_stats, extract_directory, OWNERSHIP_DIR_DEPTH};

/// Get the canonical actor key for a commit.
fn actor_key<'a>(commit: &'a GitCommit, aliases: &'a AliasMap) -> Cow<'a, str> {
    if commit.author.email.is_empty() {
        Cow::Borrowed(commit.author.name.as_str())
    } else {
        Cow::Borrowed(aliases.canonical_email(&commit.author.email))
    }
}

/// Scanner orchestrates commit analysis with baseline building and signal detection.
pub struct Scanner {
    pub baselines: BaselineStats,
    pub aliases: AliasMap,
    pub ci_allowlist: CIAllowlist,
    pub first_commit_window: usize,
    pub sensitive_paths: SensitivePathConfig,
    detectors: Vec<Box<dyn SignalDetector>>,
}

impl Scanner {
    /// Create a new Scanner with the given alias map, CI allowlist, and default detectors.
    pub fn new(
        aliases: AliasMap,
        ci_allowlist: CIAllowlist,
        first_commit_window: usize,
        sensitive_paths: SensitivePathConfig,
    ) -> Self {
        Self {
            baselines: BaselineStats::default(),
            aliases,
            ci_allowlist,
            first_commit_window,
            sensitive_paths,
            detectors: default_detectors(),
        }
    }

    /// Build baselines from commits in the given repository.
    pub fn build_baselines(
        &mut self,
        repo: &str,
        since: Option<&str>,
        until: Option<&str>,
    ) -> anyhow::Result<u64> {
        let mut count = 0u64;
        let mut first_commit_buffers: HashMap<String, VecDeque<u64>> = HashMap::new();
        scan_git_log(repo, since, until, |commit| {
            count += 1;
            let actor_key = actor_key(commit, &self.aliases);
            self.baselines.update_time(actor_key.as_ref(), &commit.author_time);
            let stats = non_ignored_size_stats(commit);
            if stats.files_changed > 0 {
                self.baselines
                    .update_size(actor_key.as_ref(), stats.additions, stats.deletions, stats.files_changed);
            }

            // Track sensitive path touches
            let has_sensitive = commit.files.iter().any(|f| self.sensitive_paths.matches(&f.path));
            if has_sensitive {
                self.baselines.update_sensitive_touch(actor_key.as_ref());
            }

            // Track touched directories for ownership signal
            for file in &commit.files {
                let dir = extract_directory(&file.path, OWNERSHIP_DIR_DEPTH);
                self.baselines.update_touched_directory(actor_key.as_ref(), &dir);
            }

            if self.first_commit_window > 0 {
                let non_ignored_changes = stats.additions + stats.deletions;
                if non_ignored_changes == 0 {
                    return Ok(());
                }
                let buffer = first_commit_buffers
                    .entry(actor_key.into_owned())
                    .or_insert_with(VecDeque::new);
                buffer.push_back(non_ignored_changes);
                if buffer.len() > self.first_commit_window {
                    buffer.pop_front();
                }
            }
            Ok(())
        })?;
        if self.first_commit_window > 0 {
            for (_, buffer) in first_commit_buffers {
                for total_changes in buffer {
                    self.baselines.update_first_commit_changes(total_changes);
                }
            }
        }
        Ok(count)
    }

    /// Scan commits and collect suspicious ones above the threshold.
    pub fn scan_suspicious(
        &self,
        repo: &str,
        since: Option<&str>,
        until: Option<&str>,
        threshold: f64,
        top: usize,
    ) -> anyhow::Result<(Vec<SuspiciousCommit>, u64)> {
        let mut suspicious = Vec::new();
        let mut suspicious_total = 0u64;
        let mut remaining_by_actor: HashMap<String, u64> = HashMap::new();

        scan_git_log(repo, since, until, |commit| {
            let actor = actor_key(commit, &self.aliases);
            let remaining = remaining_by_actor.entry(actor.to_string()).or_insert_with(|| {
                self.baselines
                    .actor(actor.as_ref())
                    .map(|baseline| baseline.total_commits())
                    .unwrap_or(0)
            });
            let remaining_including = *remaining;
            let (score, signals) = self.score_commit(commit, remaining_including);
            if score >= threshold {
                suspicious_total += 1;
                let entry = self.build_suspicious_commit(commit, score, signals);
                insert_top_suspicious(&mut suspicious, entry, top);
            }
            if *remaining > 0 {
                *remaining -= 1;
            }
            Ok(())
        })?;

        suspicious.sort_by(|a, b| {
            b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal)
        });

        Ok((suspicious, suspicious_total))
    }

    /// Score a single commit against baselines using configured detectors.
    pub fn score_commit(&self, commit: &GitCommit, actor_commits_remaining: u64) -> (f64, Vec<Signal>) {
        let actor = actor_key(commit, &self.aliases);
        let baseline = match self.baselines.actor(actor.as_ref()) {
            Some(value) => value,
            None => return (0.0, vec![]),
        };

        let ctx = CommitContext {
            commit,
            actor_key: actor.as_ref(),
            aliases: &self.aliases,
            all_baselines: &self.baselines,
            ci_allowlist: &self.ci_allowlist,
            first_commit_window: self.first_commit_window,
            actor_commits_remaining,
            non_ignored: non_ignored_size_stats(commit),
            sensitive_paths: &self.sensitive_paths,
        };

        let mut signals = Vec::new();
        for detector in &self.detectors {
            signals.extend(detector.detect(&ctx, baseline));
        }

        let score = signals.iter().map(|signal| signal.weight).sum();
        (score, signals)
    }

    /// Build a SuspiciousCommit from a GitCommit with score and signals.
    fn build_suspicious_commit(
        &self,
        commit: &GitCommit,
        score: f64,
        signals: Vec<Signal>,
    ) -> SuspiciousCommit {
        let author_email = self.aliases.canonical_email(&commit.author.email);
        let committer_email = self.aliases.canonical_email(&commit.committer.email);
        SuspiciousCommit {
            sha: commit.sha.clone(),
            author: Identity {
                name: commit.author.name.clone(),
                email: author_email.to_string(),
            },
            committer: Identity {
                name: commit.committer.name.clone(),
                email: committer_email.to_string(),
            },
            ts: commit.author_time.clone(),
            score,
            signals,
            summary: CommitSummary {
                additions: commit.additions,
                deletions: commit.deletions,
                files_changed: commit.files.len() as u64,
                parents: commit.parents.clone(),
                message: commit.message.clone(),
            },
        }
    }
}

/// Iterate over commits in a git repository.
pub fn scan_git_log<F>(
    repo: &str,
    since: Option<&str>,
    until: Option<&str>,
    mut handle: F,
) -> anyhow::Result<()>
where
    F: FnMut(&GitCommit) -> anyhow::Result<()>,
{
    let mut child = spawn_git_log(repo, since, until)?;
    let stdout = child.stdout.take().context("git log missing stdout")?;
    let mut stream = GitLogStream::new(BufReader::new(stdout));
    while let Some(commit) = stream.next() {
        let commit = commit?;
        handle(&commit)?;
    }

    let status = child.wait().context("failed to wait on git log")?;
    if !status.success() {
        bail!("git log exited with status: {status}");
    }

    Ok(())
}

/// Insert a suspicious commit into the top-N list, maintaining sort order.
fn insert_top_suspicious(
    suspicious: &mut Vec<SuspiciousCommit>,
    entry: SuspiciousCommit,
    top: usize,
) {
    if top == 0 {
        return;
    }
    suspicious.push(entry);
    if suspicious.len() > top {
        suspicious.sort_by(|a, b| {
            b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal)
        });
        suspicious.truncate(top);
    }
}
