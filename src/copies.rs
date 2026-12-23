//! Finding commits that repeat an older commit, as a cherry-pick does.
//!
//! With `--all-branches` the same change often appears several times: once
//! where it was written and once on each release branch it was cherry-picked
//! to. Every copy has the author, author date, subject and file changes of
//! the original, and a committer and commit date of its own.
//!
//! Scoring each copy as a separate commit reports one change several times,
//! counts it several times in its author's baselines, and reads the later
//! commit date and different committer as anomalies.
//!
//! Finding copies takes two steps. The baseline pass groups commits by a key
//! made of what `git log` already prints. Between the passes, the commits in
//! each group have their content compared, and only a commit that changes
//! exactly what an older one in its group changes is a copy.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

use anyhow::{Context, bail};

use crate::git_log::GitCommit;

/// A first, cheap fingerprint of the change a commit makes, apart from where
/// it sits.
///
/// Two commits share a key when they have the same author, author date,
/// subject line, and the same files with the same added and deleted line
/// counts. That is not proof that they make the same change: line counts say
/// nothing about which lines, and a binary file has no counts at all. Anyone
/// forging a commit chooses all of these. So a shared key only makes two
/// commits candidates, and `CopyIndex::confirm` decides.
///
/// Merges and commits without file changes have no key.
pub fn copy_key(commit: &GitCommit) -> Option<u64> {
    if commit.parents.len() > 1 || commit.files.is_empty() {
        return None;
    }
    let mut hasher = DefaultHasher::new();
    commit.author.name.hash(&mut hasher);
    commit.author.email.hash(&mut hasher);
    commit.author_time.hash(&mut hasher);
    commit
        .message
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .hash(&mut hasher);

    let mut files: Vec<_> = commit
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.additions, file.deletions))
        .collect();
    files.sort_unstable();
    files.hash(&mut hasher);
    Some(hasher.finish())
}

struct Sighting {
    /// Whether the most recently recorded commit with this key was signed.
    signed: bool,
    /// The first commit recorded under the key, until a second one arrives
    /// and both move to the key's group.
    newest: String,
}

/// What the baseline pass learns when it records a commit.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    /// No commit with this key was recorded before.
    First,
    /// A newer commit with this key was already recorded.
    Again { newer_was_signed: bool },
}

/// How the scoring pass treats a commit that has a key.
#[derive(Debug, PartialEq, Eq)]
pub enum Role<'a> {
    /// The only commit with its key, or the oldest one. The baselines hold
    /// an entry for it.
    Counted,
    /// Changes exactly what this older commit changes.
    CopyOf(&'a str),
    /// Shares a key with an older commit but changes something else, or its
    /// content could not be compared. Scored as a commit of its own. The
    /// baselines hold no entry for it, because they count each key once.
    LookAlike,
}

/// Which commits are copies, built on the baseline pass and read on the
/// scoring pass.
///
/// Memory: one small entry per commit that has a key during the baseline
/// pass, and afterwards the hashes of the commits that share a key with
/// another. This is the only per-commit state the scanner keeps (see
/// ADR-011), and it exists only with `--all-branches`.
#[derive(Default)]
pub struct CopyIndex {
    sightings: HashMap<u64, Sighting>,
    /// The commits under each key that more than one commit has, newest first.
    groups: HashMap<u64, Vec<String>>,
    /// Commits whose content equals an older commit's in their group: copy
    /// to original. Empty until `confirm` runs, so that without it nothing
    /// is treated as a copy.
    confirmed: HashMap<String, String>,
}

impl CopyIndex {
    /// Record a commit. Commits must arrive newest first, as `git log` gives
    /// them, so the last commit recorded under a key is the oldest one.
    pub fn record(&mut self, key: u64, sha: &str, signed: bool) -> Seen {
        match self.sightings.get_mut(&key) {
            None => {
                self.sightings.insert(
                    key,
                    Sighting {
                        signed,
                        newest: sha.to_string(),
                    },
                );
                Seen::First
            }
            Some(sighting) => {
                let newer_was_signed = sighting.signed;
                sighting.signed = signed;
                let newest = std::mem::take(&mut sighting.newest);
                self.groups
                    .entry(key)
                    .or_insert_with(|| vec![newest])
                    .push(sha.to_string());
                Seen::Again { newer_was_signed }
            }
        }
    }

    /// The oldest commit with this key, when more than one commit has it.
    pub fn original(&self, key: u64) -> Option<&str> {
        self.groups
            .get(&key)
            .and_then(|group| group.last())
            .map(String::as_str)
    }

    /// Every commit that shares a key with another: the ones whose content
    /// has to be compared.
    pub fn candidates(&self) -> Vec<String> {
        self.groups.values().flatten().cloned().collect()
    }

    /// Decide which candidates are copies, given a fingerprint of what each
    /// one changes (see `content_fingerprints`).
    ///
    /// Within a group, a commit is a copy of the oldest commit that has the
    /// same fingerprint. A commit without a fingerprint is never a copy and
    /// never an original. Call this once, after the baseline pass.
    pub fn confirm(&mut self, fingerprints: &HashMap<String, String>) {
        // The baseline pass is over; its bookkeeping is no longer needed.
        self.sightings = HashMap::new();
        for group in self.groups.values() {
            let mut oldest_with: HashMap<&str, &str> = HashMap::new();
            for sha in group.iter().rev() {
                let Some(fingerprint) = fingerprints.get(sha) else {
                    continue;
                };
                match oldest_with.get(fingerprint.as_str()) {
                    Some(original) => {
                        self.confirmed.insert(sha.clone(), (*original).to_string());
                    }
                    None => {
                        oldest_with.insert(fingerprint, sha);
                    }
                }
            }
        }
    }

    /// How to treat the commit `sha`, which has the key `key`.
    pub fn role(&self, key: u64, sha: &str) -> Role<'_> {
        match self.original(key) {
            None => Role::Counted,
            Some(original) if original == sha => Role::Counted,
            Some(_) => match self.confirmed.get(sha) {
                Some(original) => Role::CopyOf(original),
                None => Role::LookAlike,
            },
        }
    }
}

/// A fingerprint of what each commit changes, by commit hash.
///
/// This is `git patch-id` over the commit's diff with no context lines. A
/// change keeps its fingerprint when it is cherry-picked onto a branch where
/// the surrounding lines differ, and loses it when any added or removed line
/// differs. For a binary file the fingerprint covers the hashes of the old
/// and new content.
///
/// A commit whose diff is empty is missing from the result.
pub fn content_fingerprints(
    repo: &str,
    shas: Vec<String>,
) -> anyhow::Result<HashMap<String, String>> {
    if shas.is_empty() {
        return Ok(HashMap::new());
    }
    // Explicit settings so that the diff does not depend on the user's git
    // config and no external diff or text-conversion program is run.
    let mut diff = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "diff-tree",
            "--stdin",
            "--root",
            "-p",
            "-U0",
            "-M",
            "--full-index",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to spawn git diff-tree")?;
    let mut diff_in = diff.stdin.take().context("git diff-tree missing stdin")?;
    let diff_out = diff.stdout.take().context("git diff-tree missing stdout")?;

    let mut ids = Command::new("git")
        .args(["patch-id", "--stable"])
        .stdin(Stdio::from(diff_out))
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("failed to spawn git patch-id")?;
    let mut ids_out = ids.stdout.take().context("git patch-id missing stdout")?;

    // The commit list goes in on a thread of its own: both ends of the
    // pipeline block once a pipe fills, so writing and reading must overlap.
    let writer = std::thread::spawn(move || -> std::io::Result<()> {
        for sha in &shas {
            writeln!(diff_in, "{sha}")?;
        }
        Ok(())
    });
    let mut output = String::new();
    ids_out
        .read_to_string(&mut output)
        .context("failed to read git patch-id output")?;

    let written = writer.join();
    let diff_status = diff.wait().context("failed to wait on git diff-tree")?;
    let ids_status = ids.wait().context("failed to wait on git patch-id")?;
    if !diff_status.success() {
        bail!("git diff-tree exited with status: {diff_status}");
    }
    if !ids_status.success() {
        bail!("git patch-id exited with status: {ids_status}");
    }
    match written {
        Ok(result) => result.context("failed to write the commit list to git diff-tree")?,
        Err(_) => bail!("the thread writing to git diff-tree panicked"),
    }

    let mut fingerprints = HashMap::new();
    for line in output.lines() {
        if let Some((fingerprint, sha)) = line.split_once(' ') {
            fingerprints.insert(sha.trim().to_string(), fingerprint.to_string());
        }
    }
    Ok(fingerprints)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_log::{GitFileStat, GitPerson};

    fn commit(sha: &str, committer: &str, committer_time: &str) -> GitCommit {
        GitCommit {
            sha: sha.to_string(),
            author: GitPerson {
                name: "Author".to_string(),
                email: "author@example.com".to_string(),
            },
            committer: GitPerson {
                name: committer.to_string(),
                email: format!("{committer}@example.com"),
            },
            author_time: "2024-01-01T10:00:00+02:00".to_string(),
            committer_time: committer_time.to_string(),
            parents: vec!["p".to_string()],
            message: "Fix the parser\n\nDetails.".to_string(),
            files: vec![
                GitFileStat {
                    additions: Some(3),
                    deletions: Some(1),
                    path: "src/parser.c".to_string(),
                },
                GitFileStat {
                    additions: None,
                    deletions: None,
                    path: "tests/data.bin".to_string(),
                },
            ],
            additions: 3,
            deletions: 1,
            ..Default::default()
        }
    }

    #[test]
    fn a_cherry_pick_has_the_key_of_its_original() {
        let original = commit("aaa", "Author", "2024-01-01T10:00:00+02:00");
        let mut picked = commit("bbb", "Maintainer", "2024-03-01T09:00:00+00:00");
        picked.message.push_str("\n(cherry picked from commit aaa)");
        assert!(copy_key(&original).is_some());
        assert_eq!(copy_key(&original), copy_key(&picked));
    }

    #[test]
    fn the_same_metadata_on_different_files_or_line_counts_is_a_different_key() {
        let original = commit("aaa", "Author", "2024-01-01T10:00:00+02:00");

        let mut extra_file = commit("bbb", "Author", "2024-01-01T10:00:00+02:00");
        extra_file.files.push(GitFileStat {
            additions: Some(40),
            deletions: Some(0),
            path: ".github/workflows/release.yml".to_string(),
        });
        assert_ne!(copy_key(&original), copy_key(&extra_file));

        let mut more_lines = commit("ccc", "Author", "2024-01-01T10:00:00+02:00");
        more_lines.files[0].additions = Some(30);
        assert_ne!(copy_key(&original), copy_key(&more_lines));
    }

    #[test]
    fn merges_and_empty_commits_have_no_key() {
        let mut merge = commit("aaa", "Author", "2024-01-01T10:00:00+02:00");
        merge.parents.push("q".to_string());
        assert_eq!(copy_key(&merge), None);

        let mut empty = commit("bbb", "Author", "2024-01-01T10:00:00+02:00");
        empty.files.clear();
        assert_eq!(copy_key(&empty), None);
    }

    #[test]
    fn the_last_commit_recorded_is_the_original() {
        let mut index = CopyIndex::default();
        // Newest first: two cherry-picks, then the commit they copy.
        assert_eq!(index.record(7, "pick-2", false), Seen::First);
        assert_eq!(
            index.record(7, "pick-1", true),
            Seen::Again {
                newer_was_signed: false
            }
        );
        assert_eq!(
            index.record(7, "original", true),
            Seen::Again {
                newer_was_signed: true
            }
        );
        assert_eq!(index.record(8, "unrelated", false), Seen::First);

        assert_eq!(index.original(7), Some("original"));
        assert_eq!(index.original(8), None);

        let mut candidates = index.candidates();
        candidates.sort();
        assert_eq!(candidates, vec!["original", "pick-1", "pick-2"]);
    }

    fn fingerprints(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(sha, fingerprint)| (sha.to_string(), fingerprint.to_string()))
            .collect()
    }

    #[test]
    fn nothing_is_a_copy_until_content_is_compared() {
        let mut index = CopyIndex::default();
        index.record(7, "pick", false);
        index.record(7, "original", false);
        index.record(8, "unrelated", false);

        assert_eq!(index.role(7, "original"), Role::Counted);
        assert_eq!(index.role(7, "pick"), Role::LookAlike);
        assert_eq!(index.role(8, "unrelated"), Role::Counted);
    }

    #[test]
    fn a_shared_key_with_different_content_is_not_a_copy() {
        let mut index = CopyIndex::default();
        // Newest first. The forgery has the key of a real change but adds
        // other lines; the pick is a real cherry-pick of that change.
        index.record(7, "forgery", false);
        index.record(7, "pick", false);
        index.record(7, "original", true);
        index.confirm(&fingerprints(&[
            ("forgery", "ffff"),
            ("pick", "aaaa"),
            ("original", "aaaa"),
        ]));

        assert_eq!(index.role(7, "original"), Role::Counted);
        assert_eq!(index.role(7, "pick"), Role::CopyOf("original"));
        assert_eq!(index.role(7, "forgery"), Role::LookAlike);
    }

    #[test]
    fn copies_of_a_look_alike_point_at_the_oldest_commit_with_their_content() {
        let mut index = CopyIndex::default();
        // A backport reworded the change, and was then picked once more.
        index.record(7, "backport-pick", false);
        index.record(7, "backport", false);
        index.record(7, "original", false);
        index.confirm(&fingerprints(&[
            ("backport-pick", "bbbb"),
            ("backport", "bbbb"),
            ("original", "aaaa"),
        ]));

        assert_eq!(index.role(7, "backport"), Role::LookAlike);
        assert_eq!(index.role(7, "backport-pick"), Role::CopyOf("backport"));
    }

    #[test]
    fn a_commit_without_a_fingerprint_is_scored_as_its_own() {
        let mut index = CopyIndex::default();
        index.record(7, "pick", false);
        index.record(7, "original", false);
        index.confirm(&fingerprints(&[("original", "aaaa")]));
        assert_eq!(index.role(7, "pick"), Role::LookAlike);

        // Nor does a missing fingerprint make two commits equal.
        let mut neither = CopyIndex::default();
        neither.record(9, "pick", false);
        neither.record(9, "original", false);
        neither.confirm(&HashMap::new());
        assert_eq!(neither.role(9, "pick"), Role::LookAlike);
    }
}
