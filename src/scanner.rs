use std::borrow::Cow;
use std::io::BufReader;

use anyhow::{Context, bail};

use crate::aliases::AliasMap;
use crate::allowlist::CIAllowlist;
use crate::baseline::BaselineStats;
use crate::git_log::{GitCommit, GitLogStream, spawn_git_log};
use crate::report::{Signal, SuspiciousCommit, Identity, CommitSummary};
use crate::signals::{SignalDetector, CommitContext, default_detectors};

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
    detectors: Vec<Box<dyn SignalDetector>>,
}

impl Scanner {
    /// Create a new Scanner with the given alias map, CI allowlist, and default detectors.
    pub fn new(aliases: AliasMap, ci_allowlist: CIAllowlist) -> Self {
        Self {
            baselines: BaselineStats::default(),
            aliases,
            ci_allowlist,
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
        scan_git_log(repo, since, until, |commit| {
            count += 1;
            let actor_key = actor_key(commit, &self.aliases);
            self.baselines.update(
                actor_key.as_ref(),
                commit.additions,
                commit.deletions,
                commit.files.len() as u64,
                &commit.author_time,
            );
            Ok(())
        })?;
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

        scan_git_log(repo, since, until, |commit| {
            let (score, signals) = self.score_commit(commit);
            if score >= threshold {
                suspicious_total += 1;
                let entry = self.build_suspicious_commit(commit, score, signals);
                insert_top_suspicious(&mut suspicious, entry, top);
            }
            Ok(())
        })?;

        suspicious.sort_by(|a, b| {
            b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal)
        });

        Ok((suspicious, suspicious_total))
    }

    /// Score a single commit against baselines using configured detectors.
    pub fn score_commit(&self, commit: &GitCommit) -> (f64, Vec<Signal>) {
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
