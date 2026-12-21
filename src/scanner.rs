use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::io::BufReader;

use anyhow::{Context, bail};
use indicatif::ProgressBar;

use crate::aliases::AliasMap;
use crate::allowlist::CIAllowlist;
use crate::baseline::BaselineStats;
use crate::git_log::{GitCommit, GitLogStream, LogOptions, spawn_git_log};
use crate::report::{Signal, SuspiciousCommit, Identity, CommitSummary, ActorProfile, ActorCommitRef};
use crate::sensitive_paths::SensitivePathConfig;
use crate::signature::SignatureProbe;
use crate::signals::{SignalDetector, CommitContext, non_ignored_size_stats, extract_directory, OWNERSHIP_DIR_DEPTH};

/// Get the canonical actor key for a commit.
///
/// Uses the **author** email (not committer) because:
/// - The author is who actually wrote the potentially suspicious code
/// - Committer often just reflects git workflow operations (rebase, cherry-pick)
/// - Security analysis focuses on "who wrote this" rather than "who pushed it"
///
/// Falls back to author name if email is empty.
/// See docs/anomaly_signals.md "Actor Aggregation" for full rationale.
fn actor_key<'a>(commit: &'a GitCommit, aliases: &'a AliasMap) -> Cow<'a, str> {
    if commit.author.email.is_empty() {
        Cow::Borrowed(commit.author.name.as_str())
    } else {
        Cow::Borrowed(aliases.canonical_email(&commit.author.email))
    }
}

/// Key for per-committer statistics: the committer email after alias
/// resolution, or the committer name when the email is empty.
pub(crate) fn committer_key<'a>(commit: &'a GitCommit, aliases: &'a AliasMap) -> &'a str {
    if commit.committer.email.is_empty() {
        commit.committer.name.as_str()
    } else {
        aliases.canonical_email(&commit.committer.email)
    }
}

/// Structure for aggregating actor statistics during scan.
#[derive(Default)]
pub struct ActorAggregation {
    pub total_score: f64,
    pub max_commit_score: f64,
    pub suspicious_commit_count: u64,
    pub signal_counts: HashMap<String, u64>,
    /// Top commits: (score, sha, ts, signal_types)
    pub top_commits: Vec<(f64, String, String, Vec<String>)>,
}

/// Result of scanning for suspicious commits, including actor aggregations.
pub struct ScanResult {
    pub suspicious: Vec<SuspiciousCommit>,
    pub suspicious_count: u64,
    pub actor_aggregations: HashMap<String, ActorAggregation>,
    /// Commits carrying a signature of any kind (unverified).
    pub signed_commits: u64,
    /// Diff-stat rows that could not be parsed and were skipped.
    pub unparsed_numstat_lines: u64,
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
    /// Create a new Scanner with the given alias map, CI allowlist, and detectors.
    pub fn new(
        aliases: AliasMap,
        ci_allowlist: CIAllowlist,
        first_commit_window: usize,
        sensitive_paths: SensitivePathConfig,
        detectors: Vec<Box<dyn SignalDetector>>,
    ) -> Self {
        Self {
            baselines: BaselineStats::default(),
            aliases,
            ci_allowlist,
            first_commit_window,
            sensitive_paths,
            detectors,
        }
    }

    /// Build baselines from commits in the given repository.
    pub fn build_baselines(
        &mut self,
        opts: &LogOptions,
        progress: Option<&ProgressBar>,
    ) -> anyhow::Result<u64> {
        let mut count = 0u64;
        let mut first_commit_buffers: HashMap<String, VecDeque<u64>> = HashMap::new();
        scan_git_log(opts, |commit| {
            count += 1;
            if let Some(pb) = progress {
                pb.set_position(count);
            }
            let actor_key = actor_key(commit, &self.aliases);
            self.baselines.update_time(actor_key.as_ref(), &commit.author_time);
            self.baselines.update_timestamps(actor_key.as_ref(), &commit.author_time);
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

            // Track the earliest commit per directory for the ownership signal
            for file in &commit.files {
                let dir = extract_directory(&file.path, OWNERSHIP_DIR_DEPTH);
                self.baselines
                    .update_touched_directory(actor_key.as_ref(), &dir, &commit.sha);
            }

            // Track signing habits per author and per committer
            self.baselines.update_signing(
                actor_key.as_ref(),
                committer_key(commit, &self.aliases),
                commit.signature.is_signed(),
            );

            // Track message length for message anomaly signal
            let msg_len = commit.message.trim().len() as f64;
            self.baselines.update_message_length(actor_key.as_ref(), msg_len);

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
        opts: &LogOptions,
        threshold: f64,
        top: usize,
        actor_top_commits: usize,
        progress: Option<&ProgressBar>,
    ) -> anyhow::Result<ScanResult> {
        let mut suspicious = Vec::new();
        let mut suspicious_total = 0u64;
        let mut count = 0u64;
        let mut remaining_by_actor: HashMap<String, u64> = HashMap::new();
        let mut actor_aggregations: HashMap<String, ActorAggregation> = HashMap::new();
        let mut signed_commits = 0u64;
        let mut unparsed_numstat_lines = 0u64;

        scan_git_log(opts, |commit| {
            count += 1;
            if commit.signature.is_signed() {
                signed_commits += 1;
            }
            // git cannot re-create a merge of three or more parents. In place of
            // its diff it prints a one-line notice, which is not a lost row.
            let notice_only = opts.merge_diff && commit.parents.len() > 2;
            if !notice_only {
                unparsed_numstat_lines += commit.unparsed_lines;
            }
            if let Some(pb) = progress {
                pb.set_position(count);
            }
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
                let entry = self.build_suspicious_commit(commit, score, signals.clone());
                insert_top_suspicious(&mut suspicious, entry, top);

                // Aggregate by actor
                let agg = actor_aggregations
                    .entry(actor.to_string())
                    .or_default();
                agg.total_score += score;
                if score > agg.max_commit_score {
                    agg.max_commit_score = score;
                }
                agg.suspicious_commit_count += 1;

                // Count signal types
                let mut signal_types = Vec::new();
                for signal in &signals {
                    *agg.signal_counts.entry(signal.signal_type.clone()).or_insert(0) += 1;
                    signal_types.push(signal.signal_type.clone());
                }

                // Track top commits for this actor
                agg.top_commits.push((score, commit.sha.clone(), commit.author_time.clone(), signal_types));
                if agg.top_commits.len() > actor_top_commits {
                    agg.top_commits.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
                    agg.top_commits.truncate(actor_top_commits);
                }
            }
            if *remaining > 0 {
                *remaining -= 1;
            }
            Ok(())
        })?;

        suspicious.sort_by(|a, b| {
            b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal)
        });

        Ok(ScanResult {
            suspicious,
            suspicious_count: suspicious_total,
            actor_aggregations,
            signed_commits,
            unparsed_numstat_lines,
        })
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

        // An empty float sum is -0.0, which would print as "-0.0" in the report.
        let score = signals.iter().map(|signal| signal.weight).sum::<f64>() + 0.0;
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
            committer_ts: commit.committer_time.clone(),
            signature: commit.signature.clone(),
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

    /// Build actor profiles from aggregations, sorted by the specified ranking.
    pub fn build_actor_profiles(
        &self,
        aggregations: HashMap<String, ActorAggregation>,
        ranking: &str,
    ) -> Vec<ActorProfile> {
        let mut profiles: Vec<ActorProfile> = aggregations
            .into_iter()
            .map(|(canonical_email, mut agg)| {
                // Sort top commits by score descending
                agg.top_commits.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

                // Get total commits and timestamps from baseline
                let (total_commits, first_seen, last_seen) = self.baselines
                    .actor(&canonical_email)
                    .map(|b| {
                        (
                            b.total_commits(),
                            b.first_seen.clone().unwrap_or_default(),
                            b.last_seen.clone().unwrap_or_default(),
                        )
                    })
                    .unwrap_or((0, String::new(), String::new()));

                // Get email aliases
                let email_aliases = self.aliases.aliases_for(&canonical_email);

                // Convert top commits to ActorCommitRef
                let top_commits: Vec<ActorCommitRef> = agg.top_commits
                    .into_iter()
                    .map(|(score, sha, ts, signal_types)| ActorCommitRef {
                        sha,
                        score,
                        ts,
                        signal_types,
                    })
                    .collect();

                ActorProfile {
                    canonical_email,
                    email_aliases,
                    total_score: agg.total_score,
                    max_commit_score: agg.max_commit_score,
                    total_commits,
                    suspicious_commit_count: agg.suspicious_commit_count,
                    first_seen,
                    last_seen,
                    signal_counts: agg.signal_counts,
                    top_commits,
                }
            })
            .collect();

        // Sort by the specified ranking
        match ranking {
            "max_commit_score" => {
                profiles.sort_by(|a, b| {
                    b.max_commit_score.partial_cmp(&a.max_commit_score).unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            _ => {
                // Default: total_score
                profiles.sort_by(|a, b| {
                    b.total_score.partial_cmp(&a.total_score).unwrap_or(std::cmp::Ordering::Equal)
                });
            }
        }

        profiles
    }
}

/// Iterate over commits in a git repository, newest first.
///
/// Each commit's signature information is read from its raw object through a
/// `git cat-file --batch` process that runs alongside `git log`.
pub fn scan_git_log<F>(opts: &LogOptions, mut handle: F) -> anyhow::Result<()>
where
    F: FnMut(&GitCommit) -> anyhow::Result<()>,
{
    let mut child = spawn_git_log(opts)?;
    let stdout = child.stdout.take().context("git log missing stdout")?;
    let mut probe = SignatureProbe::spawn(opts.repo)?;
    let mut stream = GitLogStream::new(BufReader::new(stdout));
    while let Some(commit) = stream.next() {
        let mut commit = commit?;
        commit.signature = probe.lookup(&commit.sha)?;
        handle(&commit)?;
    }

    let status = child.wait().context("failed to wait on git log")?;
    if !status.success() {
        if opts.merge_diff {
            bail!(
                "git log exited with status: {status}. Merge diffs need git 2.36 or newer \
                 and a writable object store; retry with --no-merge-diff if that is the cause."
            );
        }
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
