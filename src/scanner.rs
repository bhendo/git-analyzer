use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::io::BufReader;

use anyhow::{Context, bail};
use indicatif::ProgressBar;

use crate::aliases::AliasMap;
use crate::allowlist::CIAllowlist;
use crate::baseline::{BaselineStats, parse_timestamp};
use crate::copies::{CopyIndex, Role, Seen, content_fingerprints, copy_key};
use crate::git_log::{GitCommit, GitLogStream, LogOptions, spawn_git_log};
use crate::report::{
    ActorCommitRef, ActorProfile, CommitSummary, Identity, Signal, SuspiciousCommit,
};
use crate::sensitive_paths::{CategoryCounts, SensitivePathConfig};
use crate::signals::{
    CommitContext, CommitPosition, OWNERSHIP_DIR_DEPTH, SensitiveHistory, SignalDetector,
    SignalKind, extract_directory, non_ignored_size_stats,
};
use crate::signature::SignatureProbe;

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

/// What is left of an actor's history at the current point of the scan,
/// counting the commit being scored.
#[derive(Debug, Clone, Copy, Default)]
struct ActorRemaining {
    commits: u64,
    sensitive: CategoryCounts,
}

/// The counts with the current commit's own touches taken out.
fn earlier(
    remaining: &CategoryCounts,
    touched: &[bool; crate::sensitive_paths::SensitiveCategory::COUNT],
) -> CategoryCounts {
    let mut out = *remaining;
    for (slot, hit) in out.iter_mut().zip(touched) {
        if *hit {
            *slot = slot.saturating_sub(1);
        }
    }
    out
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

/// A commit's score, the signals behind it, and the distinct kinds of
/// evidence those signals amount to.
#[derive(Default)]
pub struct Scored {
    pub score: f64,
    pub signals: Vec<Signal>,
    pub kinds: Vec<SignalKind>,
}

/// Result of scanning for suspicious commits, including actor aggregations.
pub struct ScanResult {
    pub suspicious: Vec<SuspiciousCommit>,
    pub suspicious_count: u64,
    /// Commits that reached the threshold on too few kinds of evidence.
    pub held_back_count: u64,
    /// Commits recognised as copies of an older commit.
    pub copy_commits: u64,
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
    /// Author time of the earliest commit seen on the baseline pass. `None`
    /// when the scan starts at `--since`: the history began before the
    /// window, and the scan cannot see when.
    history_start_ts: Option<i64>,
    /// Tags that point at a commit on no branch, by commit.
    off_branch_tags: HashMap<String, Vec<String>>,
    /// Which commits repeat an older one. `None` unless copies are collapsed.
    copies: Option<CopyIndex>,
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
            history_start_ts: None,
            off_branch_tags: HashMap::new(),
            copies: None,
        }
    }

    /// Treat commits that repeat an older commit as copies of it. Call this
    /// before `build_baselines`.
    pub fn collapse_copies(&mut self) {
        self.copies = Some(CopyIndex::default());
    }

    /// Supply the tags that point at commits on no branch.
    pub fn set_off_branch_tags(&mut self, tags: HashMap<String, Vec<String>>) {
        self.off_branch_tags = tags;
    }

    /// Whether a detector with this name is active in this scan.
    pub fn has_detector(&self, name: &str) -> bool {
        self.detectors
            .iter()
            .any(|detector| detector.name() == name)
    }

    /// How many kinds of evidence the active detectors can put on one commit.
    ///
    /// A detector that only corroborates counts when a detector of a kind it
    /// corroborates is active as well; without one it never fires.
    pub fn reachable_kinds(&self) -> usize {
        let mut standalone: Vec<SignalKind> = Vec::new();
        for detector in &self.detectors {
            if detector.corroborates().is_none() && !standalone.contains(&detector.kind()) {
                standalone.push(detector.kind());
            }
        }
        let mut kinds = standalone.clone();
        for detector in &self.detectors {
            let Some(wanted) = detector.corroborates() else {
                continue;
            };
            if wanted.iter().any(|kind| standalone.contains(kind))
                && !kinds.contains(&detector.kind())
            {
                kinds.push(detector.kind());
            }
        }
        kinds.len()
    }

    /// Build baselines from commits in the given repository.
    pub fn build_baselines(
        &mut self,
        opts: &LogOptions,
        progress: Option<&ProgressBar>,
    ) -> anyhow::Result<u64> {
        let mut count = 0u64;
        let mut first_commit_buffers: HashMap<String, VecDeque<u64>> = HashMap::new();
        let mut history_start: Option<i64> = None;
        scan_git_log(opts, false, |commit| {
            count += 1;
            if let Some(pb) = progress {
                pb.set_position(count);
            }
            let actor_key = actor_key(commit, &self.aliases);
            if let Some(ts) = parse_timestamp(&commit.author_time) {
                history_start = Some(history_start.map_or(ts, |earliest| earliest.min(ts)));
            }

            // Every commit counts for where its author has worked and for
            // how its committer signs, copy or not.
            for file in &commit.files {
                let dir = extract_directory(&file.path, OWNERSHIP_DIR_DEPTH);
                self.baselines
                    .update_touched_directory(actor_key.as_ref(), &dir, &commit.sha);
            }
            let signed = commit.signature.is_signed();
            self.baselines
                .update_committer_signing(committer_key(commit, &self.aliases), signed);

            // A change that exists in several copies counts once for its
            // author. The newest copy arrives first and is the one counted;
            // only the signature state is corrected as older copies arrive,
            // so that it ends up being the original's.
            let seen = match (self.copies.as_mut(), copy_key(commit)) {
                (Some(index), Some(key)) => index.record(key, &commit.sha, signed),
                _ => Seen::First,
            };
            if let Seen::Again { newer_was_signed } = seen {
                self.baselines.replace_author_signature(
                    actor_key.as_ref(),
                    newer_was_signed,
                    signed,
                );
                return Ok(());
            }
            self.baselines
                .replace_author_signature(actor_key.as_ref(), false, signed);

            self.baselines
                .update_time(actor_key.as_ref(), &commit.author_time);
            self.baselines
                .update_timestamps(actor_key.as_ref(), &commit.author_time);
            let stats = non_ignored_size_stats(commit);
            if stats.files_changed > 0 {
                self.baselines.update_size(
                    actor_key.as_ref(),
                    stats.additions,
                    stats.deletions,
                    stats.files_changed,
                );
            }

            // Track sensitive path touches, per category
            let touched = self
                .sensitive_paths
                .categories_touched(commit.files.iter().map(|f| f.path.as_str()));
            self.baselines
                .update_sensitive_touch(actor_key.as_ref(), &touched);

            // Track message length for message anomaly signal
            let msg_len = commit.message.trim().len() as f64;
            self.baselines
                .update_message_length(actor_key.as_ref(), msg_len);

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
        // The oldest commit inside a date window is not where the history
        // began. Detectors treat an unknown start as no evidence.
        self.history_start_ts = if opts.since.is_some() {
            None
        } else {
            history_start
        };

        // Commits that share a key are only candidates. Compare what they
        // change before the scoring pass treats any of them as a copy.
        if let Some(index) = self.copies.as_mut() {
            let fingerprints = content_fingerprints(opts.repo, index.candidates()).context(
                "could not compare the content of commits that look like copies of one \
                 another; retry with --keep-copies to score every commit separately",
            )?;
            index.confirm(&fingerprints);
        }
        Ok(count)
    }

    /// Scan commits and collect suspicious ones above the threshold.
    pub fn scan_suspicious(
        &self,
        opts: &LogOptions,
        threshold: f64,
        min_signal_kinds: usize,
        top: usize,
        actor_top_commits: usize,
        progress: Option<&ProgressBar>,
    ) -> anyhow::Result<ScanResult> {
        let mut suspicious = Vec::new();
        let mut suspicious_total = 0u64;
        let mut held_back = 0u64;
        // A threshold of zero asks for every commit, whatever its evidence.
        let min_signal_kinds = if threshold > 0.0 { min_signal_kinds } else { 0 };
        let mut count = 0u64;
        // Counters that run down as the scan walks back in time, so each
        // commit is judged only against what came before it.
        let mut remaining_by_actor: HashMap<String, ActorRemaining> = HashMap::new();
        let mut repo_sensitive_remaining = self.baselines.repo_sensitive_touches();
        let mut actor_aggregations: HashMap<String, ActorAggregation> = HashMap::new();
        let mut signed_commits = 0u64;
        let mut unparsed_numstat_lines = 0u64;
        let mut copy_commits = 0u64;
        // Copies arrive before their original. Their hashes wait here, under
        // the original's hash, until it comes by and takes them into its
        // report entry.
        let mut copies_waiting: HashMap<String, Vec<String>> = HashMap::new();
        let parent_dates = self.has_detector("commit_older_than_parent");

        scan_git_log(opts, parent_dates, |commit| {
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
            let remaining = remaining_by_actor
                .entry(actor.to_string())
                .or_insert_with(|| {
                    self.baselines
                        .actor(actor.as_ref())
                        .map(|baseline| ActorRemaining {
                            commits: baseline.total_commits(),
                            sensitive: baseline.sensitive_touches,
                        })
                        .unwrap_or_default()
                });
            let touched = self
                .sensitive_paths
                .categories_touched(commit.files.iter().map(|f| f.path.as_str()));
            let role = match (self.copies.as_ref(), copy_key(commit)) {
                (Some(index), Some(key)) => index.role(key, &commit.sha),
                _ => Role::Counted,
            };
            // A copy of an older commit: scored only on what is its own.
            let (copy_of, copies) = match role {
                Role::CopyOf(original) => {
                    copies_waiting
                        .entry(original.to_string())
                        .or_default()
                        .push(commit.sha.clone());
                    (Some(original.to_string()), Vec::new())
                }
                _ if self.copies.is_some() => {
                    (None, copies_waiting.remove(&commit.sha).unwrap_or_default())
                }
                _ => (None, Vec::new()),
            };
            let is_copy = copy_of.is_some();
            if is_copy {
                copy_commits += 1;
            }
            // The counters include an entry for every commit except copies
            // and look-alikes, which the baselines did not count. A
            // look-alike is scored in full, so for it the counters hold
            // only earlier commits and nothing of its own to take out.
            let counted = role == Role::Counted;
            let look_alike = role == Role::LookAlike;
            let nothing = [false; crate::sensitive_paths::SensitiveCategory::COUNT];
            let own_touches = if look_alike { &nothing } else { &touched };
            let position = CommitPosition {
                actor_commits_remaining: remaining.commits + u64::from(look_alike),
                sensitive_history: SensitiveHistory {
                    actor: earlier(&remaining.sensitive, own_touches),
                    repo: earlier(&repo_sensitive_remaining, own_touches),
                },
                is_copy,
            };
            let Scored {
                score,
                signals,
                kinds,
            } = self.score_commit(commit, &position);
            if score >= threshold && kinds.len() < min_signal_kinds {
                held_back += 1;
            } else if score >= threshold {
                suspicious_total += 1;
                let mut entry = self.build_suspicious_commit(commit, score, signals.clone(), kinds);
                entry.copy_of = copy_of;
                entry.copies = copies;
                insert_top_suspicious(&mut suspicious, entry, top);

                // Aggregate by actor
                let agg = actor_aggregations.entry(actor.to_string()).or_default();
                agg.total_score += score;
                if score > agg.max_commit_score {
                    agg.max_commit_score = score;
                }
                agg.suspicious_commit_count += 1;

                // Count signal types
                let mut signal_types = Vec::new();
                for signal in &signals {
                    *agg.signal_counts
                        .entry(signal.signal_type.clone())
                        .or_insert(0) += 1;
                    signal_types.push(signal.signal_type.clone());
                }

                // Track top commits for this actor
                agg.top_commits.push((
                    score,
                    commit.sha.clone(),
                    commit.author_time.clone(),
                    signal_types,
                ));
                if agg.top_commits.len() > actor_top_commits {
                    agg.top_commits
                        .sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
                    agg.top_commits.truncate(actor_top_commits);
                }
            }
            // The baselines counted each key once, so only the commit they
            // hold an entry for uses up the counters.
            if counted {
                remaining.commits = remaining.commits.saturating_sub(1);
                remaining.sensitive = earlier(&remaining.sensitive, &touched);
                repo_sensitive_remaining = earlier(&repo_sensitive_remaining, &touched);
            }
            Ok(())
        })?;

        suspicious.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        Ok(ScanResult {
            suspicious,
            suspicious_count: suspicious_total,
            held_back_count: held_back,
            copy_commits,
            actor_aggregations,
            signed_commits,
            unparsed_numstat_lines,
        })
    }

    /// Score a single commit against baselines using configured detectors.
    pub fn score_commit(&self, commit: &GitCommit, position: &CommitPosition) -> Scored {
        let actor = actor_key(commit, &self.aliases);
        let baseline = match self.baselines.actor(actor.as_ref()) {
            Some(value) => value,
            None => return Scored::default(),
        };

        let ctx = CommitContext {
            commit,
            aliases: &self.aliases,
            all_baselines: &self.baselines,
            ci_allowlist: &self.ci_allowlist,
            first_commit_window: self.first_commit_window,
            actor_commits_remaining: position.actor_commits_remaining,
            non_ignored: non_ignored_size_stats(commit),
            sensitive_paths: &self.sensitive_paths,
            sensitive_history: position.sensitive_history,
            history_start_ts: self.history_start_ts,
            off_branch_tags: self
                .off_branch_tags
                .get(&commit.sha)
                .map(Vec::as_slice)
                .unwrap_or(&[]),
            is_copy: position.is_copy,
        };

        let mut signals = Vec::new();
        let mut kinds = Vec::new();
        // Detectors that only corroborate run second, and only when the
        // others found evidence of a kind they add context to.
        for corroborating in [false, true] {
            for detector in &self.detectors {
                match detector.corroborates() {
                    None if corroborating => continue,
                    Some(_) if !corroborating => continue,
                    Some(wanted) if !wanted.iter().any(|kind| kinds.contains(kind)) => continue,
                    _ => {}
                }
                if position.is_copy && !detector.applies_to_copies() {
                    continue;
                }
                let found = detector.detect(&ctx, baseline);
                if !found.is_empty() && !kinds.contains(&detector.kind()) {
                    kinds.push(detector.kind());
                }
                signals.extend(found);
            }
        }
        kinds.sort();

        // An empty float sum is -0.0, which would print as "-0.0" in the report.
        let score = signals.iter().map(|signal| signal.weight).sum::<f64>() + 0.0;
        Scored {
            score,
            signals,
            kinds,
        }
    }

    /// Build a SuspiciousCommit from a GitCommit with score and signals.
    fn build_suspicious_commit(
        &self,
        commit: &GitCommit,
        score: f64,
        signals: Vec<Signal>,
        kinds: Vec<SignalKind>,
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
            signal_kinds: kinds,
            signals,
            copy_of: None,
            copies: Vec::new(),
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
                agg.top_commits
                    .sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));

                // Get total commits and timestamps from baseline
                let (total_commits, first_seen, last_seen) = self
                    .baselines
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
                let top_commits: Vec<ActorCommitRef> = agg
                    .top_commits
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
                    b.max_commit_score
                        .partial_cmp(&a.max_commit_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            _ => {
                // Default: total_score
                profiles.sort_by(|a, b| {
                    b.total_score
                        .partial_cmp(&a.total_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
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
///
/// With `parent_dates`, each commit also gets the committer time of its most
/// recently committed parent, looked up through the same process. The parent
/// comes later in the stream, so it cannot be had from the log alone without
/// keeping every commit's date in memory.
pub fn scan_git_log<F>(opts: &LogOptions, parent_dates: bool, mut handle: F) -> anyhow::Result<()>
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
        if parent_dates {
            let mut newest = None;
            for parent in &commit.parents {
                if let Some(ts) = probe.committer_time(parent)? {
                    newest = Some(newest.map_or(ts, |current: i64| current.max(ts)));
                }
            }
            commit.newest_parent_committer_ts = newest;
        }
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
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        suspicious.truncate(top);
    }
}
